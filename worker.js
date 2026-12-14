export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === 'OPTIONS') return new Response(null, {headers:{'Access-Control-Allow-Origin':'*','Access-Control-Allow-Methods':'GET,POST,PUT,DELETE,OPTIONS','Access-Control-Allow-Headers':'Authorization,Content-Type'}});
    if (url.pathname === '/manifest.json')
      return new Response(MANIFEST, { headers: {'Content-Type':'application/manifest+json','Cache-Control':'public,max-age=86400'} });
    if (url.pathname === '/sw.js')
      return new Response(SW_JS, { headers: {'Content-Type':'application/javascript','Cache-Control':'no-cache'} });
    if (url.pathname === '/icon.svg')
      return new Response(ICON_SVG, { headers: {'Content-Type':'image/svg+xml','Cache-Control':'public,max-age=86400'} });
    if (url.pathname === '/api/ping') return json_r({ok:true, secret_set: !!(env && env.JWT_SECRET), secret_len: (env && env.JWT_SECRET) ? env.JWT_SECRET.length : 0});
    if (url.pathname === '/api/register' && request.method === 'POST') return handle_register(request, env);
    if (url.pathname === '/api/login'    && request.method === 'POST') return handle_login(request, env);
    if (url.pathname === '/api/hint')                                   return handle_hint(request, env);
    if (url.pathname === '/api/data'     && request.method === 'GET')  return handle_get_data(request, env);
    if (url.pathname === '/api/data'     && request.method === 'PUT')  return handle_put_data(request, env);
    if (url.pathname === '/api/ref/all')                                return handle_ref_all(request, env);
    if (url.pathname === '/api/calc/dash')  return handle_calc_dash(request, env);
    if (url.pathname === '/api/calc/maint') return handle_calc_maint(request, env);
    if (url.pathname === '/api/calc/recs')  return handle_calc_recs(request, env);
    if (url.pathname === '/api/calc/risks') return handle_calc_risks(request, env);
    if (url.pathname === '/api/push/pubkey')                                    return handle_push_pubkey(request, env);
    if (url.pathname === '/api/push/subscribe'   && request.method === 'POST')  return handle_push_subscribe(request, env);
    if (url.pathname === '/api/push/unsubscribe' && request.method === 'POST')  return handle_push_unsubscribe(request, env);
    if (url.pathname === '/api/tank/snapshot'    && request.method === 'POST')  return handle_snapshot_create(request, env);
    if (url.pathname.startsWith('/s/') && url.pathname.length > 3 && request.method === 'GET') return handle_snapshot_view(request, env);
    return new Response(APP_HTML, { headers: {'Content-Type':'text/html; charset=utf-8', 'Cache-Control':'no-cache'} });
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(handle_scheduled(env));
  }
};

// ===== WORKER API =====

function json_r(data, status) {
  return new Response(JSON.stringify(data), {
    status: status || 200,
    headers: {'Content-Type':'application/json', 'Access-Control-Allow-Origin':'*', 'Cache-Control':'no-store'}
  });
}

async function hash_pw(password, salt) {
  var enc = new TextEncoder();
  var km = await crypto.subtle.importKey('raw', enc.encode(password), {name:'PBKDF2'}, false, ['deriveBits']);
  var bits = await crypto.subtle.deriveBits({name:'PBKDF2', salt:enc.encode(salt), iterations:100000, hash:'SHA-256'}, km, 256);
  return Array.from(new Uint8Array(bits)).map(function(b){ return b.toString(16).padStart(2,'0'); }).join('');
}

function gen_salt() {
  var b = new Uint8Array(16); crypto.getRandomValues(b);
  return Array.from(b).map(function(x){ return x.toString(16).padStart(2,'0'); }).join('');
}

function gen_id() {
  var b = new Uint8Array(16); crypto.getRandomValues(b);
  return Array.from(b).map(function(x){ return x.toString(16).padStart(2,'0'); }).join('');
}

async function sign_jwt(payload, secret) {
  var enc = new TextEncoder();
  var b64u = function(s) { return btoa(s).replace(/=/g,'').replace(/\+/g,'-').replace(/\//g,'_'); };
  var hdr  = b64u(JSON.stringify({alg:'HS256',typ:'JWT'}));
  var body = b64u(JSON.stringify(payload));
  var data = hdr + '.' + body;
  var key  = await crypto.subtle.importKey('raw', enc.encode(secret), {name:'HMAC',hash:'SHA-256'}, false, ['sign']);
  var sig  = await crypto.subtle.sign('HMAC', key, enc.encode(data));
  return data + '.' + b64u(String.fromCharCode(...new Uint8Array(sig)));
}

async function verify_jwt(token, secret) {
  if (!token) return null;
  var parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    var enc = new TextEncoder();
    var key = await crypto.subtle.importKey('raw', enc.encode(secret), {name:'HMAC',hash:'SHA-256'}, false, ['verify']);
    var sig = Uint8Array.from(atob(parts[2].replace(/-/g,'+').replace(/_/g,'/')), function(c){ return c.charCodeAt(0); });
    var valid = await crypto.subtle.verify('HMAC', key, sig, enc.encode(parts[0]+'.'+parts[1]));
    if (!valid) return null;
    var p = JSON.parse(atob(parts[1].replace(/-/g,'+').replace(/_/g,'/')));
    if (p.exp && p.exp < Math.floor(Date.now()/1000)) return null;
    return p;
  } catch(e) { return null; }
}

async function auth_check(request, env) {
  var hdr = request.headers.get('Authorization') || '';
  return verify_jwt(hdr.startsWith('Bearer ') ? hdr.slice(7) : null, env.JWT_SECRET);
}

var EMPTY_DATA = JSON.stringify({tanks:[],equip:[],plants:[],stock:[],tasks:[],water:[],feeding:[],ferts:[],custom_sp:{},maint_log:[],treatment_log:[]});
var DEFAULT_PREF = JSON.stringify({temp:'C',vol:'L'});

async function handle_register(request, env) {
  if (!env || !env.JWT_SECRET) return json_r({error:'JWT_SECRET is not set in Worker environment — add it under Settings → Variables and Secrets'}, 500);
  try {
    var body = await request.json();
    var uname = (body.username || '').trim().toLowerCase();
    var pass  = body.password || '';
    var hint  = (body.hint || '').trim();
    if (!uname || uname.length < 3)             return json_r({error:'Username must be at least 3 characters'}, 400);
    if (!/^[a-z0-9._]+$/.test(uname))            return json_r({error:'Username can only contain letters, numbers, underscores and dots'}, 400);
    if (!pass || pass.length < 6)               return json_r({error:'Password must be at least 6 characters'}, 400);
    var existing = await env.DB.prepare('SELECT id FROM users WHERE username=?').bind(uname).first();
    if (existing)                               return json_r({error:'Username already taken'}, 409);
    var salt = gen_salt();
    var hash = await hash_pw(pass, salt);
    var id   = gen_id();
    var now  = new Date().toISOString();
    await env.DB.prepare('INSERT INTO users (id,username,password_hash,password_hint,created_at) VALUES (?,?,?,?,?)')
      .bind(id, uname, salt+':'+hash, hint, now).run();
    await env.DB.prepare('INSERT INTO user_data (user_id,data,pref,updated_at) VALUES (?,?,?,?)')
      .bind(id, EMPTY_DATA, DEFAULT_PREF, now).run();
    var jwt = await sign_jwt({sub:id, uname:uname, exp:Math.floor(Date.now()/1000)+60*60*24*30}, env.JWT_SECRET);
    return json_r({token:jwt, username:uname});
  } catch(e) { return json_r({error:'Server error: '+e.message}, 500); }
}

async function handle_login(request, env) {
  if (!env || !env.JWT_SECRET) return json_r({error:'JWT_SECRET is not set in Worker environment — add it under Settings → Variables and Secrets'}, 500);
  try {
    var body  = await request.json();
    var uname = (body.username || '').trim().toLowerCase();
    var pass  = body.password || '';
    var row   = await env.DB.prepare('SELECT id,username,password_hash FROM users WHERE username=?').bind(uname).first();
    if (!row) return json_r({error:'Incorrect username or password'}, 401);
    var parts = row.password_hash.split(':');
    var attempt = await hash_pw(pass, parts[0]);
    if (attempt !== parts[1]) return json_r({error:'Incorrect username or password'}, 401);
    var jwt = await sign_jwt({sub:row.id, uname:row.username, exp:Math.floor(Date.now()/1000)+60*60*24*30}, env.JWT_SECRET);
    return json_r({token:jwt, username:row.username});
  } catch(e) { return json_r({error:'Server error: '+e.message}, 500); }
}

async function handle_hint(request, env) {
  try {
    var uname = ((new URL(request.url)).searchParams.get('username') || '').trim().toLowerCase();
    var row   = await env.DB.prepare('SELECT password_hint FROM users WHERE username=?').bind(uname).first();
    return json_r({hint: row ? (row.password_hint || '') : ''});
  } catch(e) { return json_r({hint:''}); }
}

async function handle_get_data(request, env) {
  var p = await auth_check(request, env);
  if (!p) return json_r({error:'Unauthorized'}, 401);
  try {
    var row = await env.DB.prepare('SELECT data,pref FROM user_data WHERE user_id=?').bind(p.sub).first();
    if (!row) return json_r({data:JSON.parse(EMPTY_DATA), pref:JSON.parse(DEFAULT_PREF)});
    return json_r({data:JSON.parse(row.data), pref:JSON.parse(row.pref)});
  } catch(e) { return json_r({error:'Server error: '+e.message}, 500); }
}

async function handle_put_data(request, env) {
  var p = await auth_check(request, env);
  if (!p) return json_r({error:'Unauthorized'}, 401);
  try {
    var body = await request.json();
    await env.DB.prepare('INSERT OR REPLACE INTO user_data (user_id,data,pref,updated_at) VALUES (?,?,?,?)')
      .bind(p.sub, JSON.stringify(body.data||{}), JSON.stringify(body.pref||{}), new Date().toISOString()).run();
    return json_r({ok:true});
  } catch(e) { return json_r({error:'Server error: '+e.message}, 500); }
}

const ICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><rect width="512" height="512" rx="100" fill="#0a2342"/><text x="256" y="365" font-size="310" text-anchor="middle" font-family="Apple Color Emoji,Segoe UI Emoji,Noto Color Emoji,sans-serif">&#x1F420;</text></svg>`;

const MANIFEST = JSON.stringify({
  name: 'AquaTracker',
  short_name: 'AquaTracker',
  description: 'Aquarium tracking and management',
  start_url: '/',
  display: 'standalone',
  background_color: '#0a2342',
  theme_color: '#0a2342',
  icons: [{ src: '/icon.svg', sizes: 'any', type: 'image/svg+xml', purpose: 'any maskable' }]
});

const SW_JS = `
const CACHE = 'aq-v3';
self.addEventListener('install', e => { self.skipWaiting(); });
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k)))));
  self.clients.claim();
});
self.addEventListener('fetch', e => {
  if (e.request.method !== 'GET') return;
  if (!e.request.url.startsWith('http')) return;
  if (new URL(e.request.url).pathname.startsWith('/api/')) return;
  if (e.request.mode === 'navigate') {
    e.respondWith(fetch(e.request).then(r => {
      if (r.ok) { var rc = r.clone(); caches.open(CACHE).then(c => c.put(e.request, rc)); }
      return r;
    }).catch(() => caches.match(e.request)));
    return;
  }
  e.respondWith(caches.match(e.request).then(cached => cached || fetch(e.request).then(r => {
    if (r.ok) { var rc = r.clone(); caches.open(CACHE).then(c => c.put(e.request, rc)); }
    return r;
  })));
});
self.addEventListener('push', function(e) {
  var body = e.data ? e.data.text() : 'You have maintenance tasks due.';
  e.waitUntil(self.registration.showNotification('AquaTracker', {
    body: body,
    icon: '/icon.svg',
    badge: '/icon.svg',
    tag: 'aq-maint',
    renotify: true
  }));
});
self.addEventListener('notificationclick', function(e) {
  e.notification.close();
  e.waitUntil(clients.matchAll({type:'window', includeUncontrolled:true}).then(function(cs) {
    for (var i = 0; i < cs.length; i++) { if ('focus' in cs[i]) return cs[i].focus(); }
    if (clients.openWindow) return clients.openWindow('/?tab=maint');
  }));
});
`;

// ===== SPECIES DATABASE (63 species) =====
// bioload: 1=very low, 2=low, 3=medium, 4=high, 5=very high
// level: Beginner / Intermediate / Advanced
// hard_reason: why non-beginners should research first (omit for Beginner)
var SP = {
  betta:             {name:'Betta',              tmin:72,tmax:86,pmin:6.0,pmax:8.0,gmin:1, gmax:15,bioload:2,size_in:3,  min_gal:5,  level:'Beginner',     note:'Keep males alone or in a sorority.',
    incompat:{betta:'Two male bettas fight to the death.',guppy:'Bettas attack guppies for their long flowing fins.',tiger_barb:'Tiger barbs will relentlessly nip betta fins.',serpae_tetra:'Serpae tetras are fin nippers — dangerous for a betta.',black_skirt_tetra:'Black skirt tetras are known fin nippers.',blue_gourami:'Blue gouramis often bully and injure bettas.',dwarf_puffer:'Dwarf puffers bite at betta fins.'}},
  neon_tetra:        {min_fish:6, name:'Neon Tetra',          tmin:70,tmax:77,pmin:4.0,pmax:7.5,gmin:1, gmax:12,bioload:1,size_in:1.5,min_gal:10, level:'Beginner',     note:'School of 6+. Sensitive to nitrates.'},
  cardinal_tetra:    {min_fish:6, name:'Cardinal Tetra',      tmin:73,tmax:79,pmin:4.5,pmax:7.5,gmin:1, gmax:12,bioload:1,size_in:2,  min_gal:20, level:'Intermediate', hard_reason:'More sensitive to water chemistry than neon tetras. Needs consistently soft, acidic water.',note:'School of 6+. Similar to neon tetra.'},
  guppy:             {min_fish:3, name:'Guppy',               tmin:63,tmax:82,pmin:7.0,pmax:8.5,gmin:8, gmax:30,bioload:2,size_in:2,  min_gal:10, level:'Beginner',     note:'Hardy livebearer. Prefers hard water.'},
  molly:             {min_fish:3, name:'Molly',               tmin:72,tmax:82,pmin:7.0,pmax:8.5,gmin:15,gmax:35,bioload:3,size_in:4,  min_gal:20, level:'Beginner',     note:'Needs hard water. Shimmies in soft water.'},
  platy:             {min_fish:3, name:'Platy',               tmin:68,tmax:79,pmin:7.0,pmax:8.2,gmin:14,gmax:30,bioload:2,size_in:2.5,min_gal:15, level:'Beginner',     note:'Hardy livebearer. Avoid acidic water.'},
  corydoras:         {min_fish:4, name:'Corydoras',           tmin:70,tmax:81,pmin:6.0,pmax:8.0,gmin:2, gmax:15,bioload:2,size_in:2.5,min_gal:20, level:'Beginner',     note:'Group of 4+. Fine sand substrate needed.'},
  angelfish:         {name:'Angelfish',           tmin:75,tmax:86,pmin:6.0,pmax:7.4,gmin:0, gmax:15,bioload:3,size_in:6,  min_gal:30, level:'Intermediate', hard_reason:'Grows large (6 in body, taller with fins). May eat small fish. Needs tall tank.',note:'Tall tank needed. May eat small fish.',
    incompat:{tiger_barb:'Tiger barbs nip angelfish flowing fins.',serpae_tetra:'Serpae tetras nip angelfish fins.',black_skirt_tetra:'Black skirt tetras nip angelfish fins.',neon_tetra:'Angelfish eat small tetras in the wild — risky pairing.',cardinal_tetra:'Angelfish eat small tetras in the wild.',ember_tetra:'Angelfish will eat tiny ember tetras.',chili_rasbora:'Angelfish will eat micro fish like chili rasboras.',guppy:'Angelfish eat guppies — both occupy mid-water and angels grow too large.',endlers_livebearer:'Angelfish eat small livebearers like endlers.',cherry_shrimp:'Angelfish may eat cherry shrimp, especially smaller ones.',ghost_shrimp:'Angelfish eat ghost shrimp.'}},
  discus:            {min_fish:5, name:'Discus',              tmin:80,tmax:86,pmin:4.5,pmax:7.0,gmin:1, gmax:8, bioload:4,size_in:8,  min_gal:55, level:'Advanced',     hard_reason:'Requires expert-level care. Extremely sensitive to all water parameters. Daily water changes often needed.',note:'Expert level. Needs pristine water quality.'},
  ram_cichlid:       {min_fish:2, name:'Ram Cichlid',         tmin:81,tmax:86,pmin:4.0,pmax:7.0,gmin:1, gmax:10,bioload:2,size_in:3,  min_gal:20, level:'Intermediate', hard_reason:'Very sensitive to water quality and temperature drops. Not forgiving of new-tank mistakes.',note:'Very sensitive to water quality issues.'},
  african_cichlid:   {min_fish:5, name:'African Cichlid',     tmin:75,tmax:81,pmin:7.5,pmax:8.5,gmin:12,gmax:25,bioload:4,size_in:5,  min_gal:55, level:'Intermediate', hard_reason:'Aggressive. Requires alkaline hard water and specific rockwork setup. Overstocking is deliberate.',note:'Alkaline hard water essential.',
    incompat:{neon_tetra:'African cichlids eat small tetras.',cardinal_tetra:'African cichlids eat small tetras.',guppy:'African cichlids attack and eat guppies.',corydoras:'African cichlids harass and injure corydoras.',discus:'Opposite water needs — discus need soft acid water, cichlids need hard alkaline.',angelfish:'African cichlids are too aggressive for angelfish.',ram_cichlid:'Different water chemistry — cichlids need alkaline hard water, rams need soft acid.',betta:'African cichlids are too aggressive for bettas.',cherry_shrimp:'African cichlids eat shrimp.',amano_shrimp:'African cichlids eat shrimp.',ghost_shrimp:'African cichlids eat shrimp.',crystal_shrimp:'African cichlids eat shrimp.',blue_velvet_shrimp:'African cichlids eat shrimp.',snowball_shrimp:'African cichlids eat shrimp.',bamboo_shrimp:'African cichlids eat shrimp.',ember_tetra:'African cichlids eat small fish.',chili_rasbora:'African cichlids eat micro fish.',harlequin_rasbora:'African cichlids eat small fish.',zebra_danio:'African cichlids attack danios.',endlers_livebearer:'African cichlids eat small livebearers.',honey_gourami:'African cichlids are too aggressive for honey gouramis.',dwarf_gourami:'African cichlids are too aggressive for dwarf gouramis.',panda_corydoras:'African cichlids harass corydoras.',pygmy_corydoras:'African cichlids eat tiny corydoras.',otocinclus:'African cichlids harass and injure otocinclus.'}},
  goldfish:          {name:'Goldfish',            tmin:50,tmax:72,pmin:7.0,pmax:8.0,gmin:6, gmax:16,bioload:5,size_in:12, min_gal:40, level:'Beginner',     note:'Cold water. Very high bioload. Needs large tank. Not compatible with tropical fish.'},
  cherry_shrimp:     {min_fish:6, name:'Cherry Shrimp',       tmin:65,tmax:80,pmin:6.2,pmax:8.0,gmin:4, gmax:8, bioload:1,size_in:1.5,min_gal:5,  level:'Beginner',     inv:true, note:'Forgiving. Avoid copper-based medications.'},
  crystal_shrimp:    {min_fish:6, name:'Crystal Shrimp',      tmin:62,tmax:72,pmin:5.5,pmax:6.5,gmin:4, gmax:6, bioload:1,size_in:1.2,min_gal:10, level:'Advanced',     inv:true, hard_reason:'Requires RO water with remineralizer. Narrow pH and GH range. Very sensitive to any parameter shift.',note:'Advanced keeper. RO water + remineralizer.'},
  hillstream_loach:  {min_fish:3, name:'Hillstream Loach',    tmin:62,tmax:72,pmin:6.5,pmax:7.5,gmin:4, gmax:8, bioload:1,size_in:3,  min_gal:20, level:'Intermediate', hard_reason:'Needs very high flow, strong oxygenation, and cooler water. Standard setups do not suit them.',note:'Needs very high flow and oxygenation.'},
  nerite_snail:      {name:'Nerite Snail',        tmin:72,tmax:82,pmin:6.5,pmax:8.0,gmin:6, gmax:15,bioload:1,size_in:1,  min_gal:5,  level:'Beginner',     inv:true, note:'Great algae eater. Needs calcium for shell.'},
  mystery_snail:     {name:'Mystery Snail',       tmin:72,tmax:82,pmin:6.5,pmax:8.0,gmin:5, gmax:15,bioload:1,size_in:2,  min_gal:5,  level:'Beginner',     inv:true, note:'Peaceful. Supplement calcium for shell health.'},
  cpo_crayfish:      {name:'Dwarf Orange Crayfish (CPO)', tmin:65,tmax:77,pmin:6.5,pmax:8.0,gmin:6, gmax:15,bioload:2,size_in:2,  min_gal:10, level:'Intermediate', inv:true, note:'Smallest aquarium crayfish (~2"). Less aggressive than larger species but will still eat small shrimp. Needs caves and hiding spots.',
    incompat:{cherry_shrimp:'CPO will hunt and eat small shrimp.',crystal_shrimp:'CPO will eat crystal shrimp.',amano_shrimp:'CPO will hunt shrimp.',ghost_shrimp:'CPO eats ghost shrimp.',blue_velvet_shrimp:'CPO will eat neocaridina shrimp.',snowball_shrimp:'CPO will eat snowball shrimp.',bamboo_shrimp:'CPO will eat or harass bamboo shrimp.'}},
  electric_blue_crayfish: {name:'Electric Blue Crayfish', tmin:65,tmax:75,pmin:6.5,pmax:8.0,gmin:6, gmax:15,bioload:3,size_in:5,  min_gal:30, level:'Intermediate', inv:true, note:'Striking blue coloration. Highly aggressive — best kept alone or with very fast fish. Catches and eats anything slow enough.',
    incompat:{cherry_shrimp:'Electric blue crayfish eat all shrimp.',crystal_shrimp:'Electric blue crayfish eat shrimp.',amano_shrimp:'Electric blue crayfish eat shrimp.',ghost_shrimp:'Electric blue crayfish eat shrimp.',blue_velvet_shrimp:'Electric blue crayfish eat shrimp.',snowball_shrimp:'Electric blue crayfish eat shrimp.',bamboo_shrimp:'Electric blue crayfish eat shrimp.',nerite_snail:'Crayfish harass and crack snail shells.',mystery_snail:'Crayfish attack and crack snail shells.',betta:'Crayfish grab and injure slow-moving fish like bettas.',angelfish:'Crayfish can grab angelfish fins and body.',discus:'Crayfish injure slow fish like discus.',corydoras:'Crayfish attack bottom-dwelling corydoras.',guppy:'Crayfish catch and eat guppies.',neon_tetra:'Crayfish catch slow or sleeping tetras.',cardinal_tetra:'Crayfish catch small tetras.'}},
  marbled_crayfish:  {name:'Marbled Crayfish',    tmin:68,tmax:77,pmin:6.5,pmax:8.0,gmin:4, gmax:15,bioload:2,size_in:4,  min_gal:20, level:'Beginner',     inv:true, note:'All-female species that reproduces without a mate (parthenogenesis). Check local laws — invasive and banned in many countries and EU states.',
    incompat:{cherry_shrimp:'Marbled crayfish eat shrimp.',crystal_shrimp:'Marbled crayfish eat shrimp.',amano_shrimp:'Marbled crayfish eat shrimp.',ghost_shrimp:'Marbled crayfish eat shrimp.',blue_velvet_shrimp:'Marbled crayfish eat shrimp.',snowball_shrimp:'Marbled crayfish eat shrimp.',nerite_snail:'Marbled crayfish harass snails.',mystery_snail:'Marbled crayfish attack snails.',corydoras:'Marbled crayfish attack bottom dwellers.'}},
  red_swamp_crayfish: {name:'Red Swamp Crayfish',  tmin:60,tmax:75,pmin:6.5,pmax:8.5,gmin:4, gmax:20,bioload:3,size_in:5,  min_gal:30, level:'Beginner',     inv:true, note:'Extremely hardy and adaptable. Highly aggressive, digs heavily, and uproots plants. Best kept alone in a species tank.',
    incompat:{cherry_shrimp:'Red swamp crayfish eat all invertebrates.',crystal_shrimp:'Red swamp crayfish eat shrimp.',amano_shrimp:'Red swamp crayfish eat shrimp.',ghost_shrimp:'Red swamp crayfish eat shrimp.',blue_velvet_shrimp:'Red swamp crayfish eat shrimp.',snowball_shrimp:'Red swamp crayfish eat shrimp.',bamboo_shrimp:'Red swamp crayfish eat shrimp.',nerite_snail:'Crayfish crack and eat snails.',mystery_snail:'Crayfish crack and eat snails.',betta:'Crayfish grab and injure bettas.',angelfish:'Crayfish grab angelfish.',corydoras:'Crayfish attack and injure corydoras.',guppy:'Crayfish eat guppies.',neon_tetra:'Crayfish catch small tetras.',cardinal_tetra:'Crayfish catch small tetras.',hillstream_loach:'Crayfish grab bottom-clinging loaches.'}},
  white_specter_crayfish: {name:'White Specter Crayfish', tmin:60,tmax:75,pmin:6.5,pmax:8.5,gmin:4, gmax:20,bioload:3,size_in:5,  min_gal:30, level:'Beginner',     inv:true, note:'Albino/white color morph of the red swamp crayfish. Identical care requirements and aggression level. Very visually striking.',
    incompat:{cherry_shrimp:'White specter crayfish eat all shrimp.',crystal_shrimp:'White specter crayfish eat shrimp.',amano_shrimp:'White specter crayfish eat shrimp.',ghost_shrimp:'White specter crayfish eat shrimp.',blue_velvet_shrimp:'White specter crayfish eat shrimp.',snowball_shrimp:'White specter crayfish eat shrimp.',bamboo_shrimp:'White specter crayfish eat shrimp.',nerite_snail:'Crayfish crack and eat snails.',mystery_snail:'Crayfish crack and eat snails.',betta:'Crayfish grab and injure bettas.',corydoras:'Crayfish attack bottom-dwelling corydoras.',guppy:'Crayfish eat guppies.'}},
  brazos_dwarf_crayfish: {name:'Brazos Dwarf Crayfish',tmin:60,tmax:74,pmin:6.5,pmax:8.0,gmin:4, gmax:15,bioload:1,size_in:1.5,min_gal:10, level:'Intermediate', inv:true, note:'Cooler-water dwarf crayfish under 1.5". More peaceful than larger species but still eats small shrimp. Appreciates dense planting.',
    incompat:{cherry_shrimp:'Brazos dwarf crayfish hunt small shrimp.',crystal_shrimp:'Brazos dwarf crayfish eat shrimp.',amano_shrimp:'Brazos dwarf crayfish eat shrimp.',ghost_shrimp:'Brazos dwarf crayfish eat ghost shrimp.',blue_velvet_shrimp:'Brazos dwarf crayfish eat neocaridina shrimp.',snowball_shrimp:'Brazos dwarf crayfish eat snowball shrimp.'}},
  cajun_dwarf_crayfish: {name:'Cajun Dwarf Crayfish',  tmin:65,tmax:75,pmin:6.5,pmax:8.0,gmin:4, gmax:15,bioload:1,size_in:1.5,min_gal:10, level:'Intermediate', inv:true, note:'One of the smallest crayfish (~1.5"). Brown with lateral stripes. Similar temperament to CPO. Rarely available but worth seeking out.',
    incompat:{cherry_shrimp:'Cajun dwarf crayfish eat small shrimp.',crystal_shrimp:'Cajun dwarf crayfish eat shrimp.',amano_shrimp:'Cajun dwarf crayfish hunt shrimp.',ghost_shrimp:'Cajun dwarf crayfish eat ghost shrimp.',blue_velvet_shrimp:'Cajun dwarf crayfish eat neocaridina shrimp.',snowball_shrimp:'Cajun dwarf crayfish eat snowball shrimp.'}},
  red_claw_crayfish: {name:'Red Claw Crayfish',    tmin:70,tmax:82,pmin:7.0,pmax:8.5,gmin:6, gmax:20,bioload:4,size_in:8,  min_gal:55, level:'Advanced',     inv:true, hard_reason:'Large Australian species reaching 8". Needs 55+ gal, strong filtration, and meaty diet. Highly aggressive — eats most tankmates.',note:'Australian species, one of the largest aquarium crayfish. Males have red patches on claws. Best kept alone in a large species tank.',
    incompat:{cherry_shrimp:'Red claw crayfish eat all invertebrates.',crystal_shrimp:'Red claw crayfish eat shrimp.',amano_shrimp:'Red claw crayfish eat shrimp.',ghost_shrimp:'Red claw crayfish eat shrimp.',blue_velvet_shrimp:'Red claw crayfish eat shrimp.',snowball_shrimp:'Red claw crayfish eat shrimp.',bamboo_shrimp:'Red claw crayfish eat shrimp.',nerite_snail:'Red claw crayfish crack and eat snails.',mystery_snail:'Red claw crayfish crack and eat snails.',betta:'Red claw crayfish grab and injure bettas.',angelfish:'Red claw crayfish grab fish.',discus:'Red claw crayfish injure slow fish.',corydoras:'Red claw crayfish attack corydoras.',guppy:'Red claw crayfish eat guppies.',neon_tetra:'Red claw crayfish catch small fish.',cardinal_tetra:'Red claw crayfish catch small fish.',hillstream_loach:'Red claw crayfish grab bottom-clinging fish.',kuhli_loach:'Red claw crayfish grab kuhli loaches.'}},
  zebra_danio:       {min_fish:6, name:'Zebra Danio',         tmin:64,tmax:75,pmin:6.0,pmax:8.0,gmin:2, gmax:20,bioload:2,size_in:2,  min_gal:10, level:'Beginner',     note:'Active schooler of 6+. Very hardy beginner fish.'},
  harlequin_rasbora: {min_fish:6, name:'Harlequin Rasbora',   tmin:72,tmax:82,pmin:6.0,pmax:7.5,gmin:1, gmax:12,bioload:1,size_in:2,  min_gal:10, level:'Beginner',     note:'School of 6+. Peaceful community fish.'},
  rummy_nose_tetra:  {min_fish:8, name:'Rummy Nose Tetra',    tmin:75,tmax:82,pmin:5.5,pmax:7.0,gmin:1, gmax:10,bioload:1,size_in:2,  min_gal:20, level:'Intermediate', hard_reason:'Red nose fades quickly with any water quality issue. Sensitive to nitrates and pH. Needs aged, soft water.',note:'School of 8+. Red head intensifies in good water.'},
  black_skirt_tetra: {min_fish:6, name:'Black Skirt Tetra',   tmin:70,tmax:81,pmin:6.0,pmax:7.5,gmin:4, gmax:15,bioload:2,size_in:2.5,min_gal:20, level:'Beginner',     note:'School of 6+. May nip long-finned tankmates.',
    incompat:{betta:'Black skirt tetras nip long fins — dangerous for bettas.',guppy:'Black skirt tetras target guppy tails.',angelfish:'Black skirt tetras may nip angelfish fins.'}},
  dwarf_gourami:     {name:'Dwarf Gourami',       tmin:72,tmax:82,pmin:6.0,pmax:7.5,gmin:4, gmax:10,bioload:2,size_in:3.5,min_gal:15, level:'Beginner',     note:'Males territorial with each other. Peaceful otherwise.'},
  kuhli_loach:       {min_fish:4, name:'Kuhli Loach',         tmin:74,tmax:86,pmin:5.5,pmax:7.0,gmin:1, gmax:10,bioload:2,size_in:4,  min_gal:20, level:'Beginner',     note:'Nocturnal. Needs hiding spots and soft substrate.'},
  bristlenose_pleco: {name:'Bristlenose Pleco',   tmin:73,tmax:81,pmin:6.5,pmax:7.5,gmin:2, gmax:20,bioload:4,size_in:5,  min_gal:30, level:'Beginner',     note:'Great algae eater. Needs driftwood in diet.'},
  otocinclus:        {min_fish:4, name:'Otocinclus',          tmin:72,tmax:79,pmin:6.0,pmax:7.5,gmin:4, gmax:15,bioload:1,size_in:2,  min_gal:10, level:'Intermediate', hard_reason:'Often starve if insufficient algae. Sensitive initially. Keep in groups of 4+.',note:'Groups of 4+. Feeds on soft algae and blanched veg.'},
  ember_tetra:       {min_fish:8, name:'Ember Tetra',         tmin:73,tmax:84,pmin:5.0,pmax:7.0,gmin:1, gmax:10,bioload:1,size_in:0.8,min_gal:10, level:'Beginner',     note:'Tiny nano fish. School of 8+. Loves planted tanks.'},
  chili_rasbora:     {min_fish:10, name:'Chili Rasbora',       tmin:68,tmax:82,pmin:4.0,pmax:7.0,gmin:1, gmax:8, bioload:1,size_in:0.7,min_gal:5,  level:'Intermediate', hard_reason:'Tiny fish needing soft, acidic water. Sensitive to hard water and high pH.',note:'Micro fish (0.7 in). School of 10+. Nano tank gem.'},
  white_cloud_minnow:{min_fish:6, name:'White Cloud Minnow',  tmin:59,tmax:72,pmin:6.0,pmax:8.0,gmin:5, gmax:19,bioload:1,size_in:1.5,min_gal:10, level:'Beginner',     note:'Cold water fish. Do not keep with tropical species.'},
  swordtail:         {min_fish:3, name:'Swordtail',           tmin:65,tmax:82,pmin:7.0,pmax:8.3,gmin:12,gmax:30,bioload:3,size_in:5,  min_gal:20, level:'Beginner',     note:'Active jumper - use a lid. Males aggressive together.'},
  tiger_barb:        {min_fish:8, name:'Tiger Barb',          tmin:68,tmax:79,pmin:6.0,pmax:7.0,gmin:5, gmax:15,bioload:2,size_in:3,  min_gal:20, level:'Intermediate', hard_reason:'Notorious fin nippers. Must be kept in large groups (8+) or they terrorise tankmates.',note:'Semi-aggressive fin nipper. Keep 8+ to spread chasing.',
    incompat:{betta:'Tiger barbs will relentlessly nip betta fins.',angelfish:'Tiger barbs nip angelfish flowing fins.',guppy:'Tiger barbs target guppy tails.',endlers_livebearer:'Tiger barbs nip fins of endler livebearers.',dwarf_gourami:'Tiger barbs nip the soft fins of dwarf gouramis.',honey_gourami:'Tiger barbs nip honey gourami fins.',pearl_gourami:'Tiger barbs nip pearl gourami fins.',swordtail:'Tiger barbs target the long tail fins of swordtails.'}},
  endlers_livebearer:{min_fish:3, name:'Endler Livebearer',   tmin:72,tmax:82,pmin:6.5,pmax:8.5,gmin:10,gmax:30,bioload:1,size_in:1.5,min_gal:5,  level:'Beginner',     note:'Hardy livebearer. Males are brilliantly colored.'},
  electric_blue_ram: {min_fish:2, name:'Electric Blue Ram',   tmin:78,tmax:85,pmin:5.0,pmax:7.0,gmin:1, gmax:8, bioload:2,size_in:3,  min_gal:20, level:'Advanced',     hard_reason:'Selectively bred variety with weaker immunity. Extremely sensitive to temperature swings and poor water quality.',note:'Very temperature sensitive. Needs stable warm water.'},
  boesemani_rainbow: {min_fish:6, name:'Boesemani Rainbow',   tmin:75,tmax:86,pmin:7.0,pmax:8.0,gmin:9, gmax:19,bioload:3,size_in:4.5,min_gal:55, level:'Intermediate', hard_reason:'Grows to 4.5 inches and needs a school of 6+ in a 55g+ tank. Specific water chemistry needed.',note:'School of 6+. Active swimmer. Grows to 4.5 inches.'},
  amano_shrimp:      {min_fish:3, name:'Amano Shrimp',        tmin:65,tmax:80,pmin:6.0,pmax:8.0,gmin:4, gmax:12,bioload:1,size_in:2,  min_gal:10, level:'Beginner',     inv:true, note:'Best algae-eating shrimp. Safe with most fish.'},
  panda_corydoras:   {min_fish:4, name:'Panda Corydoras',     tmin:68,tmax:77,pmin:6.0,pmax:7.4,gmin:2, gmax:12,bioload:1,size_in:2,  min_gal:15, level:'Beginner',     note:'Smaller cory species. Cooler water. Group of 4+.'},
  red_cherry_barb:   {min_fish:6, name:'Red Cherry Barb',     tmin:72,tmax:79,pmin:6.0,pmax:7.5,gmin:5, gmax:19,bioload:2,size_in:2,  min_gal:20, level:'Beginner',     note:'Peaceful despite the barb name. Males are bright red.'},
  honey_gourami:     {name:'Honey Gourami',       tmin:72,tmax:82,pmin:6.0,pmax:7.5,gmin:4, gmax:10,bioload:1,size_in:2,  min_gal:10, level:'Beginner',     note:'Very peaceful and shy. Good beginner community fish.'},
  // --- Additional species ---
  oscar:                {name:'Oscar',                 tmin:74,tmax:81,pmin:6.0,pmax:8.0,gmin:5, gmax:20,bioload:5,size_in:14, min_gal:75,  level:'Intermediate', hard_reason:'Grows to 14 inches and produces enormous waste. Needs 75g+ and frequent large water changes.',note:'Highly intelligent. Very messy feeder. Needs 75g minimum.',
    incompat:{neon_tetra:'Oscars eat small fish — neons are prey.',cardinal_tetra:'Oscars eat small tetras.',guppy:'Oscars eat guppies.',corydoras:'Oscars often eat or injure corydoras.',cherry_shrimp:'Oscars eat shrimp.',amano_shrimp:'Oscars eat shrimp.',ghost_shrimp:'Oscars eat shrimp.',angelfish:'Oscars are too large and aggressive for angels.',discus:'Oscars are too aggressive and messy for discus.',ember_tetra:'Oscars eat tiny fish like ember tetras.',chili_rasbora:'Oscars eat micro fish.',endlers_livebearer:'Oscars eat small livebearers.',harlequin_rasbora:'Oscars eat small rasboras.',zebra_danio:'Oscars eat small fish — danios are prey.',rummy_nose_tetra:'Oscars eat small tetras.',black_skirt_tetra:'Oscars eat tetras.',lemon_tetra:'Oscars eat small tetras.',glowlight_tetra:'Oscars eat small tetras.',serpae_tetra:'Oscars eat small tetras.',honey_gourami:'Oscars are too large and aggressive for honey gouramis.',dwarf_gourami:'Oscars are too large and aggressive for dwarf gouramis.',sparkling_gourami:'Oscars eat tiny fish like sparkling gouramis.',crystal_shrimp:'Oscars eat shrimp.',blue_velvet_shrimp:'Oscars eat shrimp.',snowball_shrimp:'Oscars eat shrimp.',bamboo_shrimp:'Oscars eat shrimp.',nerite_snail:'Oscars harass and injure snails.',mystery_snail:'Oscars harass and injure snails.',otocinclus:'Oscars eat small catfish like otocinclus.',african_dwarf_frog:'Oscars eat African dwarf frogs.',panda_corydoras:'Oscars eat or injure small corydoras.',pygmy_corydoras:'Oscars eat tiny corydoras.',celestial_pearl_danio:'Oscars eat nano fish like CPDs.',red_cherry_barb:'Oscars eat small fish like cherry barbs.'}},
  convict_cichlid:      {name:'Convict Cichlid',       tmin:68,tmax:82,pmin:6.5,pmax:8.0,gmin:9, gmax:20,bioload:3,size_in:5,  min_gal:30,  level:'Intermediate', hard_reason:'Extremely aggressive, especially when breeding. Will attack fish twice its size. Best as a species pair.',note:'Hardy but aggressive. Prolific breeder.',
    incompat:{neon_tetra:'Convicts are extremely aggressive — will kill small tetras.',cardinal_tetra:'Convicts will kill small tetras.',guppy:'Convicts attack and kill guppies.',molly:'Convicts are too aggressive for mollies.',platy:'Convicts are too aggressive for platys.',corydoras:'Convicts harass and injure corydoras.',honey_gourami:'Convicts are too aggressive for honey gouramis.',cherry_shrimp:'Convicts eat shrimp.',amano_shrimp:'Convicts eat shrimp.',angelfish:'Convicts are extremely aggressive — will attack and injure angelfish.',betta:'Convicts will attack and injure bettas.',dwarf_gourami:'Convicts are too aggressive for dwarf gouramis.',pearl_gourami:'Convicts are too aggressive for pearl gouramis.',sparkling_gourami:'Convicts eat tiny fish like sparkling gouramis.',ember_tetra:'Convicts will kill small fish like ember tetras.',chili_rasbora:'Convicts will kill micro fish.',harlequin_rasbora:'Convicts are too aggressive for rasboras.',zebra_danio:'Convicts are too aggressive for danios.',rummy_nose_tetra:'Convicts will kill small tetras.',lemon_tetra:'Convicts attack small tetras.',glowlight_tetra:'Convicts attack small tetras.',black_skirt_tetra:'Convicts are too aggressive for tetras.',serpae_tetra:'Convicts attack all small fish.',endlers_livebearer:'Convicts attack small livebearers.',swordtail:'Convicts are too aggressive for swordtails.',otocinclus:'Convicts harass and injure otocinclus.',ghost_shrimp:'Convicts eat shrimp.',blue_velvet_shrimp:'Convicts eat shrimp.',snowball_shrimp:'Convicts eat shrimp.',crystal_shrimp:'Convicts eat shrimp.',panda_corydoras:'Convicts harass and injure corydoras.',pygmy_corydoras:'Convicts eat or injure tiny corydoras.',red_cherry_barb:'Convicts are too aggressive for small barbs.',african_dwarf_frog:'Convicts attack African dwarf frogs.'}},
  firemouth_cichlid:    {name:'Firemouth Cichlid',     tmin:75,tmax:86,pmin:6.5,pmax:8.0,gmin:5, gmax:25,bioload:3,size_in:5,  min_gal:30,  level:'Intermediate', hard_reason:'Semi-aggressive, especially when breeding. Pair bond strongly and defend territory vigorously.',note:'Brilliant red throat display. Semi-aggressive when breeding.',
    incompat:{neon_tetra:'Firemouths eat small tetras, especially during breeding.',cardinal_tetra:'Firemouths eat small tetras.',ember_tetra:'Firemouths eat tiny fish.',chili_rasbora:'Firemouths eat micro fish.',cherry_shrimp:'Firemouths eat shrimp.',amano_shrimp:'Firemouths eat shrimp.',ghost_shrimp:'Firemouths eat shrimp.',blue_velvet_shrimp:'Firemouths eat shrimp.',snowball_shrimp:'Firemouths eat shrimp.',otocinclus:'Firemouths harass and may injure otocinclus.',pygmy_corydoras:'Firemouths eat tiny corydoras.',celestial_pearl_danio:'Firemouths eat nano fish.'}},
  clown_loach:          {min_fish:5, name:'Clown Loach',           tmin:77,tmax:86,pmin:6.0,pmax:7.5,gmin:5, gmax:12,bioload:3,size_in:12, min_gal:75,  level:'Intermediate', hard_reason:'Sold small but grows to 12 inches over years. Needs a school of 5+ and a large tank long term.',note:'Grows very large slowly. Great snail eater. School of 5+.',
    incompat:{nerite_snail:'Clown loaches eat snails — nerites will not survive.',mystery_snail:'Clown loaches eat snails.',assassin_snail:'Clown loaches eat snails.',trumpet_snail:'Clown loaches eat snails.',ramshorn_snail:'Clown loaches eat snails.'}},
  yoyo_loach:           {min_fish:4, name:'Yo-yo Loach',           tmin:75,tmax:86,pmin:6.0,pmax:7.5,gmin:3, gmax:12,bioload:2,size_in:3,  min_gal:20,  level:'Beginner',     note:'Active snail eater. Playful and social. Keep in groups of 4+.',
    incompat:{nerite_snail:'Yo-yo loaches eat snails.',mystery_snail:'Yo-yo loaches eat snails.',assassin_snail:'Yo-yo loaches eat snails.',trumpet_snail:'Yo-yo loaches eat snails.',ramshorn_snail:'Yo-yo loaches eat snails.'}},
  siamese_algae_eater:  {name:'Siamese Algae Eater',   tmin:75,tmax:79,pmin:6.5,pmax:7.5,gmin:5, gmax:20,bioload:2,size_in:5,  min_gal:30,  level:'Beginner',     note:'One of the few fish that eats black beard algae. Peaceful. Best in schools or alone.'},
  red_tail_shark:       {name:'Red-tail Black Shark',  tmin:72,tmax:79,pmin:6.5,pmax:7.5,gmin:5, gmax:20,bioload:2,size_in:6,  min_gal:30,  level:'Intermediate', hard_reason:'Highly territorial with own kind and similar-shaped fish. Only one per tank. Aggression increases with age.',note:'Only one per tank. Territorial with similar-shaped fish.',
    incompat:{red_tail_shark:'Two red-tail sharks cannot share a tank — the dominant one will bully or kill the other.',flying_fox:'Red-tail sharks aggressively defend territory against similarly shaped fish like the flying fox.',siamese_algae_eater:'Red-tail sharks may persistently chase siamese algae eaters due to their similar elongated shape.'}},
  pearl_gourami:        {name:'Pearl Gourami',         tmin:77,tmax:82,pmin:6.0,pmax:8.0,gmin:5, gmax:25,bioload:2,size_in:4.5,min_gal:30,  level:'Beginner',     note:'Peaceful and beautiful. One of the best community gouramis. Hardy.'},
  blue_gourami:         {name:'Blue Gourami',          tmin:72,tmax:82,pmin:6.0,pmax:8.5,gmin:5, gmax:35,bioload:2,size_in:5,  min_gal:20,  level:'Beginner',     note:'Very hardy and adaptable. Males can be aggressive with each other. Keep one male.',
    incompat:{betta:'Blue gouramis often bully and injure bettas.'}},
  sparkling_gourami:    {min_fish:3, name:'Sparkling Gourami',     tmin:72,tmax:82,pmin:6.0,pmax:7.5,gmin:5, gmax:15,bioload:1,size_in:1.5,min_gal:10,  level:'Beginner',     note:'Tiny gourami that makes audible clicking sounds. Peaceful nano fish.'},
  congo_tetra:          {min_fish:6, name:'Congo Tetra',           tmin:73,tmax:82,pmin:6.0,pmax:7.5,gmin:3, gmax:18,bioload:2,size_in:3.5,min_gal:30,  level:'Beginner',     note:'Large, spectacular tetra. Males develop flowing fins. School of 6+.'},
  serpae_tetra:         {min_fish:8, name:'Serpae Tetra',          tmin:72,tmax:79,pmin:5.5,pmax:7.5,gmin:5, gmax:15,bioload:1,size_in:1.5,min_gal:20,  level:'Intermediate', hard_reason:'Notorious fin nippers with slow or long-finned fish. Must be in large groups (8+) to reduce nipping behavior.',note:'School of 8+. Do not keep with slow or long-finned fish.',
    incompat:{betta:'Serpae tetras are known fin nippers — dangerous for bettas.',angelfish:'Serpae tetras nip angelfish fins.',guppy:'Serpae tetras target guppy tails.',endlers_livebearer:'Serpae tetras nip fins of endler livebearers.'}},
  lemon_tetra:          {min_fish:6, name:'Lemon Tetra',           tmin:72,tmax:82,pmin:6.0,pmax:7.5,gmin:5, gmax:20,bioload:1,size_in:1.5,min_gal:15,  level:'Beginner',     note:'Peaceful schooler of 6+. Yellow color intensifies in good water.'},
  glowlight_tetra:      {min_fish:6, name:'Glowlight Tetra',       tmin:72,tmax:80,pmin:5.5,pmax:7.5,gmin:4, gmax:15,bioload:1,size_in:1.5,min_gal:10,  level:'Beginner',     note:'Peaceful schooler of 6+. Bright orange stripe glows under aquarium lighting.'},
  rosy_barb:            {min_fish:6, name:'Rosy Barb',             tmin:64,tmax:75,pmin:6.5,pmax:7.5,gmin:5, gmax:19,bioload:2,size_in:4,  min_gal:30,  level:'Beginner',     note:'Cooler water barb. Active schooler of 6+. Males turn rosy-red when breeding.'},
  pygmy_corydoras:      {min_fish:8, name:'Pygmy Corydoras',       tmin:68,tmax:77,pmin:6.0,pmax:7.8,gmin:2, gmax:15,bioload:1,size_in:1,  min_gal:10,  level:'Beginner',     note:'Tiny cory (1 in). Mid-water swimmer unlike most corys. Group of 8+.'},
  neon_rainbowfish:     {min_fish:6, name:'Neon Rainbowfish',      tmin:72,tmax:82,pmin:7.0,pmax:8.0,gmin:8, gmax:18,bioload:2,size_in:2.5,min_gal:20,  level:'Beginner',     note:'Vivid red and blue coloration. Active schooler of 6+. Easy to keep.'},
  celestial_pearl_danio:{min_fish:6, name:'Celestial Pearl Danio', tmin:73,tmax:79,pmin:6.5,pmax:7.5,gmin:2, gmax:15,bioload:1,size_in:1,  min_gal:10,  level:'Intermediate', hard_reason:'Shy and easily outcompeted for food. Needs a calm, planted nano setup away from boisterous fish.',note:'Stunning nano fish. Calm planted tank only. School of 8+.'},
  pearl_danio:          {min_fish:6, name:'Pearl Danio',           tmin:64,tmax:77,pmin:6.5,pmax:7.5,gmin:5, gmax:20,bioload:1,size_in:2,  min_gal:15,  level:'Beginner',     note:'Hardy active schooler. Very forgiving beginner fish. Group of 6+.'},
  medaka:               {min_fish:4, name:'Medaka (Japanese Rice Fish)', tmin:64,tmax:80,pmin:6.5,pmax:8.5,gmin:4, gmax:20,bioload:1,size_in:1.5,min_gal:5,   level:'Beginner',     note:'Extremely hardy Japanese rice fish. Adapts to a wide range of water conditions. Can be kept outdoors in warm climates. Many colour varieties share identical care.'},
  blue_medaka:          {min_fish:4, name:'Blue Medaka',            tmin:64,tmax:80,pmin:6.5,pmax:8.5,gmin:4, gmax:20,bioload:1,size_in:1.5,min_gal:5,   level:'Beginner',     note:'Popular blue colour morph of Oryzias latipes. Identical care to standard Medaka. Great for nano and planted tanks.'},
  white_medaka:         {min_fish:4, name:'White/Platinum Medaka',  tmin:64,tmax:80,pmin:6.5,pmax:8.5,gmin:4, gmax:20,bioload:1,size_in:1.5,min_gal:5,   level:'Beginner',     note:'Platinum/white colour morph. Same easy care as standard Medaka. Very striking against a dark substrate.'},
  koi_medaka:           {min_fish:4, name:'Koi Medaka',             tmin:64,tmax:80,pmin:6.5,pmax:8.5,gmin:4, gmax:20,bioload:1,size_in:1.5,min_gal:5,   level:'Beginner',     note:'Multicolour koi-patterned medaka morph. Same care as standard Medaka. Popular in Japanese pond and nano aquarium keeping.'},
  african_dwarf_frog:   {min_fish:2, name:'African Dwarf Frog',    tmin:72,tmax:82,pmin:6.5,pmax:7.5,gmin:5, gmax:20,bioload:1,size_in:1.5,min_gal:10,  level:'Beginner',     note:'Fully aquatic amphibian. Peaceful. Must surface for air. Avoid strong flow.'},
  dwarf_puffer:         {name:'Dwarf Puffer',          tmin:74,tmax:82,pmin:6.5,pmax:7.5,gmin:5, gmax:15,bioload:2,size_in:1,  min_gal:5,   level:'Advanced',     hard_reason:'Nips fins of any tankmate including its own kind. Needs live snails or frozen foods — will not eat dry food.',note:'Keep alone or in species tank. Needs live snails or frozen food.',
    incompat:{betta:'Dwarf puffers bite betta fins.',guppy:'Dwarf puffers nip guppy fins and tails.',angelfish:'Dwarf puffers bite at fins.',tiger_barb:'Both species are aggressive — conflict is inevitable.',cherry_shrimp:'Puffers eat shrimp.',amano_shrimp:'Puffers eat shrimp.',ghost_shrimp:'Puffers eat shrimp.',nerite_snail:'Puffers eat snails.',mystery_snail:'Puffers eat snails.'}},
  scarlet_badis:        {name:'Scarlet Badis',         tmin:72,tmax:82,pmin:6.5,pmax:7.5,gmin:5, gmax:15,bioload:1,size_in:0.8,min_gal:5,   level:'Intermediate', hard_reason:'Refuses dry food in most cases. Needs live or frozen micro foods. Males highly territorial with each other.',note:'Micro fish. Needs live or frozen food. One male per tank.'},
  clown_killifish:      {min_fish:3, name:'Clown Killifish',       tmin:72,tmax:79,pmin:5.5,pmax:7.0,gmin:1, gmax:10,bioload:1,size_in:1.5,min_gal:5,   level:'Intermediate', hard_reason:'Needs soft, slightly acidic water. Surface-dwelling and will jump — a tight-fitting lid is essential.',note:'Beautiful surface fish. Must have a tight lid — it jumps.'},
  peacock_cichlid:      {min_fish:5, name:'Peacock Cichlid',       tmin:76,tmax:82,pmin:7.8,pmax:8.5,gmin:10,gmax:25,bioload:3,size_in:6,  min_gal:55,  level:'Advanced',     hard_reason:'Requires Lake Malawi water chemistry: very alkaline and hard. Still shows cichlid territorial behavior.',note:'Stunning Lake Malawi cichlid. Less aggressive than mbuna.',
    incompat:{neon_tetra:'Peacock cichlids eat small tetras.',cardinal_tetra:'Peacock cichlids eat small tetras.',ember_tetra:'Peacock cichlids eat tiny fish.',chili_rasbora:'Peacock cichlids eat micro fish.',guppy:'Peacock cichlids eat guppies.',endlers_livebearer:'Peacock cichlids eat small livebearers.',cherry_shrimp:'Peacock cichlids eat shrimp.',amano_shrimp:'Peacock cichlids eat shrimp.',ghost_shrimp:'Peacock cichlids eat shrimp.',blue_velvet_shrimp:'Peacock cichlids eat shrimp.',discus:'Opposite water needs — discus need soft acidic water, peacocks need hard alkaline.',ram_cichlid:'Opposite water needs — rams need soft acidic water, peacocks need hard alkaline.'}},
  flying_fox:           {name:'Flying Fox',            tmin:72,tmax:79,pmin:6.0,pmax:7.5,gmin:5, gmax:15,bioload:2,size_in:5,  min_gal:30,  level:'Intermediate', hard_reason:'Territorial with own kind and similar-shaped fish. Often confused with false siamese algae eater which is more aggressive.',note:'Good algae eater. One per tank unless very large.',
    incompat:{flying_fox:'Flying foxes are territorial with each other — keep only one unless the tank is very large (100g+).',red_tail_shark:'Flying foxes and red-tail sharks compete aggressively for the same territory.'}},
  bolivian_ram:         {min_fish:2, name:'Bolivian Ram',          tmin:72,tmax:79,pmin:6.5,pmax:7.5,gmin:5, gmax:15,bioload:2,size_in:3.5,min_gal:20,  level:'Beginner',     note:'Hardier and more forgiving than German Blue Ram. Great beginner cichlid.'},
  // --- Shrimp ---
  ghost_shrimp:         {min_fish:3, name:'Ghost Shrimp',          tmin:65,tmax:80,pmin:6.5,pmax:8.0,gmin:3, gmax:15,bioload:1,size_in:1.5,min_gal:5,   level:'Beginner',     inv:true, note:'Very cheap and hardy. Great tank cleaners. Avoid copper-based meds.'},
  blue_velvet_shrimp:   {min_fish:6, name:'Blue Velvet Shrimp',    tmin:65,tmax:80,pmin:6.5,pmax:8.0,gmin:4, gmax:12,bioload:1,size_in:1.5,min_gal:5,   level:'Beginner',     inv:true, note:'Color variant of Neocaridina. Same easy care as Cherry Shrimp.'},
  snowball_shrimp:      {min_fish:6, name:'Snowball Shrimp',        tmin:65,tmax:80,pmin:6.5,pmax:8.0,gmin:4, gmax:12,bioload:1,size_in:1.5,min_gal:5,   level:'Beginner',     inv:true, note:'White Neocaridina variant. Beginner-friendly. Avoid copper meds.'},
  bamboo_shrimp:        {name:'Bamboo Shrimp',          tmin:72,tmax:82,pmin:6.5,pmax:7.5,gmin:3, gmax:12,bioload:1,size_in:3,  min_gal:20,  level:'Intermediate', inv:true, hard_reason:'Filter feeder — needs good flow and fine particles in the water. Will starve without regular feeding of powdered food.',note:'Fan-feeds from the current. Needs good water flow and fine food.'},
  // --- Additional Fish ---
  black_neon_tetra:     {min_fish:6, name:'Black Neon Tetra',         tmin:72,tmax:80,pmin:5.0,pmax:7.5,gmin:1, gmax:10,bioload:1,size_in:1.5,min_gal:10, level:'Beginner',     note:'School of 6+. Hardier than neon tetra. Distinctive black and white horizontal stripe.'},
  pristella_tetra:      {min_fish:6, name:'Pristella Tetra',           tmin:72,tmax:82,pmin:6.0,pmax:8.0,gmin:5, gmax:19,bioload:1,size_in:1.8,min_gal:10, level:'Beginner',     note:'School of 6+. Very adaptable to wide pH range. Also called X-ray tetra. Peaceful community fish.'},
  silvertip_tetra:      {min_fish:6, name:'Silvertip Tetra',            tmin:64,tmax:82,pmin:6.0,pmax:8.0,gmin:5, gmax:20,bioload:1,size_in:1.5,min_gal:15, level:'Beginner',     note:'School of 6+. Silver-tipped fins with copper body. Wide temperature and pH tolerance.'},
  peppered_corydoras:   {min_fish:4, name:'Peppered Corydoras',        tmin:64,tmax:75,pmin:6.0,pmax:7.5,gmin:2, gmax:15,bioload:1,size_in:2.5,min_gal:15, level:'Beginner',     note:'Cooler water cory. Group of 4+. Very hardy. One of the first corys bred in captivity.'},
  sterbai_corydoras:    {min_fish:4, name:'Sterbai Corydoras',          tmin:75,tmax:86,pmin:6.0,pmax:7.5,gmin:2, gmax:15,bioload:1,size_in:2.5,min_gal:15, level:'Beginner',     note:'Warm-water cory with white spots on dark body. Great companion for discus. Group of 4+.'},
  paradise_fish:        {name:'Paradise Fish',              tmin:61,tmax:79,pmin:6.0,pmax:8.0,gmin:5, gmax:30,bioload:2,size_in:4,  min_gal:20, level:'Beginner',     hard_reason:'Males fight with each other and attack bettas or long-finned fish. Keep one male per tank with robust fast-moving tankmates.',note:'Cold-tolerant and very hardy. Males aggressive with each other and bettas.',
    incompat:{betta:'Paradise fish and bettas fight — males will injure or kill each other.',guppy:'Paradise fish nip guppy fins and may injure them.',endlers_livebearer:'Paradise fish attack small livebearers.',angelfish:'Paradise fish nip at angelfish flowing fins.',honey_gourami:'Paradise fish bully smaller gouramis.',dwarf_gourami:'Paradise fish are aggressive towards other gourami species.',sparkling_gourami:'Paradise fish eat tiny fish like sparkling gouramis.',neon_tetra:'Paradise fish may nip at slow-moving schooling fish.',cardinal_tetra:'Paradise fish may harass small tetras.'}},
  moonlight_gourami:    {name:'Moonlight Gourami',          tmin:77,tmax:86,pmin:6.0,pmax:7.5,gmin:2, gmax:15,bioload:2,size_in:5,  min_gal:30, level:'Beginner',     note:'Large peaceful gourami with a silver sheen. Graceful swimmer. One male recommended.'},
  kissing_gourami:      {name:'Kissing Gourami',            tmin:72,tmax:82,pmin:6.0,pmax:8.0,gmin:5, gmax:30,bioload:3,size_in:12, min_gal:55, level:'Intermediate', hard_reason:'Grows up to 12 inches. The kissing behaviour is dominance fighting, not affection. Bullies and outcompetes smaller fish.',note:'Grows very large. Kissing is dominance fighting, not affection.',
    incompat:{neon_tetra:'Kissing gouramis bully and outcompete small fish like neon tetras.',cardinal_tetra:'Kissing gouramis bully small tetras.',ember_tetra:'Kissing gouramis eat or bully tiny fish.',chili_rasbora:'Kissing gouramis bully micro fish.',honey_gourami:'Kissing gouramis dominate and stress smaller gouramis.',sparkling_gourami:'Kissing gouramis bully tiny fish like sparkling gouramis.',celestial_pearl_danio:'Kissing gouramis outcompete and stress nano fish.'}},
  thick_lipped_gourami: {name:'Thick-lipped Gourami',      tmin:72,tmax:82,pmin:6.0,pmax:7.5,gmin:4, gmax:15,bioload:2,size_in:3.5,min_gal:15, level:'Beginner',     note:'Peaceful gourami. Orange-striped males with distinctive thick lips. Good community fish.'},
  indian_glass_fish:    {min_fish:6, name:'Indian Glass Fish',          tmin:68,tmax:82,pmin:6.5,pmax:8.0,gmin:8, gmax:25,bioload:1,size_in:3,  min_gal:20, level:'Intermediate', hard_reason:'Often sold dye-injected — avoid these as the dye shortens lifespan. Needs live or frozen food; usually refuses dry food.',note:'Translucent body. Avoid dye-injected fish. Needs live or frozen food. School of 6+.'},
  roseline_shark:       {min_fish:6, name:'Roseline Shark',             tmin:60,tmax:77,pmin:6.5,pmax:7.8,gmin:5, gmax:25,bioload:3,size_in:6,  min_gal:55, level:'Intermediate', hard_reason:'Active schooler needing 6+ fish in a long 55g+ tank. Prefers cooler well-oxygenated water with moderate to high flow.',note:'Endemic to Kerala. Striking red and black lateral stripe. School of 6+. Needs long tank.'},
  odessa_barb:          {min_fish:6, name:'Odessa Barb',                tmin:68,tmax:79,pmin:6.5,pmax:7.5,gmin:5, gmax:20,bioload:2,size_in:3,  min_gal:20, level:'Beginner',     note:'Males develop a brilliant red blaze. School of 6+. Peaceful and easy to keep.'},
  giant_danio:          {min_fish:6, name:'Giant Danio',                tmin:64,tmax:79,pmin:6.0,pmax:8.0,gmin:5, gmax:20,bioload:2,size_in:4,  min_gal:30, level:'Beginner',     note:'Larger faster version of the zebra danio. School of 6+. Great dither fish for shy tankmates.'},
  filament_barb:        {min_fish:6, name:'Filament Barb',              tmin:72,tmax:82,pmin:6.0,pmax:7.5,gmin:5, gmax:20,bioload:2,size_in:5,  min_gal:30, level:'Beginner',     note:'Endemic to South India. Males develop a long dorsal filament. School of 6+.'},
  tinfoil_barb:         {min_fish:6, name:'Tinfoil Barb',               tmin:72,tmax:82,pmin:6.5,pmax:7.5,gmin:5, gmax:15,bioload:4,size_in:14, min_gal:75, level:'Intermediate', hard_reason:'Grows to 14 inches. Needs a school of 6+ in a large tank. Sold as 2-inch juveniles but outgrows most home aquariums. Eats live plants and will eat small fish that fit in its mouth.',note:'Grows very large. School of 6+ in 75g+. Eats live plants and small fish.',
    incompat:{neon_tetra:'Tinfoil barbs eat small fish like neon tetras.',cardinal_tetra:'Tinfoil barbs eat small tetras.',ember_tetra:'Tinfoil barbs eat tiny fish.',chili_rasbora:'Tinfoil barbs eat micro fish.',guppy:'Tinfoil barbs eat small fish like guppies.',endlers_livebearer:'Tinfoil barbs eat small livebearers.',cherry_shrimp:'Tinfoil barbs eat shrimp.',ghost_shrimp:'Tinfoil barbs eat shrimp.',celestial_pearl_danio:'Tinfoil barbs eat nano fish.'}},
  malabar_danio:        {min_fish:6, name:'Malabar Danio',              tmin:64,tmax:79,pmin:6.0,pmax:7.5,gmin:5, gmax:20,bioload:2,size_in:4,  min_gal:30, level:'Beginner',     note:'Active schooler from the Western Ghats. Blue and silver with yellow fins. Group of 6+.'},
  checker_barb:         {min_fish:6, name:'Checker Barb',               tmin:68,tmax:79,pmin:6.0,pmax:7.5,gmin:5, gmax:15,bioload:2,size_in:2,  min_gal:20, level:'Beginner',     note:'Small peaceful barb. Males develop orange-red coloring when in condition. School of 6+.'},
  black_ruby_barb:      {min_fish:6, name:'Black Ruby Barb',            tmin:68,tmax:79,pmin:6.0,pmax:7.5,gmin:5, gmax:15,bioload:2,size_in:2.5,min_gal:20, level:'Beginner',     note:'Males turn stunning ruby-black when breeding. School of 6+. Peaceful and beautiful.'},
  // --- Additional Indian Freshwater Species ---
  gelius_barb:          {min_fish:6, name:'Gelius Barb',               tmin:64,tmax:75,pmin:6.0,pmax:7.5,gmin:4, gmax:12,bioload:1,size_in:1.5,min_gal:10,  level:'Beginner',     note:'Tiny peaceful Indian barb. Males have golden shimmer. Groups of 6+. Good for nano tanks.'},
  ticto_barb:           {min_fish:6, name:'Ticto Barb',                tmin:64,tmax:77,pmin:6.0,pmax:7.5,gmin:5, gmax:12,bioload:1,size_in:2.5,min_gal:20,  level:'Beginner',     note:'Common Indian barb with two black spots, one near the gill and one near the tail. Peaceful schooler.'},
  spottedsail_barb:     {min_fish:6, name:'Spottedsail Barb',          tmin:64,tmax:77,pmin:6.0,pmax:7.5,gmin:5, gmax:12,bioload:1,size_in:1.5,min_gal:10,  level:'Beginner',     note:'Tiny Indian barb. Males have a spotted dorsal fin. Peaceful and good for nano community tanks.'},
  pool_barb:            {min_fish:6, name:'Pool Barb',                 tmin:64,tmax:77,pmin:6.0,pmax:7.5,gmin:5, gmax:15,bioload:2,size_in:3.0,min_gal:20,  level:'Beginner',     note:'Widespread and adaptable Indian barb. Males develop red dorsal markings. Hardy community fish.'},
  olive_barb:           {min_fish:5, name:'Olive Barb',                tmin:64,tmax:82,pmin:6.0,pmax:7.5,gmin:5, gmax:20,bioload:3,size_in:6.0,min_gal:40,  level:'Beginner',     note:'Hardy and adaptable Indian barb. Grows moderately large. Group of 5+ in a spacious tank.'},
  swamp_barb:           {min_fish:6, name:'Swamp Barb',                tmin:64,tmax:77,pmin:6.0,pmax:7.5,gmin:4, gmax:12,bioload:1,size_in:2.5,min_gal:20,  level:'Beginner',     note:'Peaceful Indian barb tolerant of a wide range of conditions. Males have a small spot near the tail.'},
  indian_flying_barb:   {min_fish:6, name:'Indian Flying Barb',        tmin:64,tmax:82,pmin:6.0,pmax:7.5,gmin:4, gmax:15,bioload:1,size_in:2.5,min_gal:20,  level:'Beginner',     note:'Active surface swimmer with long pectoral fins. Jumps very easily — tight lid is essential.'},
  slender_rasbora:      {min_fish:6, name:'Slender Rasbora',           tmin:68,tmax:82,pmin:6.0,pmax:7.5,gmin:5, gmax:15,bioload:2,size_in:4.0,min_gal:20,  level:'Beginner',     note:'Silver Indian rasbora with an orange lateral stripe. Fast and peaceful schooler.'},
  bengal_danio:         {min_fish:6, name:'Bengal Danio',              tmin:64,tmax:79,pmin:6.0,pmax:8.0,gmin:5, gmax:20,bioload:2,size_in:4.0,min_gal:30,  level:'Beginner',     note:'Active Indian danio with blue and yellow stripes. From the Ganges and Indus basins. Very hardy.'},
  badis:                {name:'Badis (Chameleon Fish)',                  tmin:64,tmax:77,pmin:6.0,pmax:7.5,gmin:5, gmax:12,bioload:2,size_in:3.0,min_gal:15,  level:'Intermediate', hard_reason:'Prefers live or frozen food; often refuses dry food. Very shy — needs dense planting and hiding spots. Males are territorial with each other.', note:'Changes colour to blend with surroundings. Shy and slow — keep with peaceful non-competitive tank mates.'},
  banded_gourami:       {name:'Banded Gourami',                         tmin:72,tmax:82,pmin:6.0,pmax:8.0,gmin:5, gmax:15,bioload:2,size_in:4.0,min_gal:20,  level:'Beginner',     note:'Beautiful Indian gourami. Males show vibrant red-orange and blue-green vertical bands. Hardy and peaceful.'},
  orange_chromide:      {name:'Orange Chromide',                        tmin:72,tmax:82,pmin:7.0,pmax:8.5,gmin:10,gmax:25,bioload:3,size_in:3.0,min_gal:20,  level:'Beginner',     note:'Native Indian cichlid from Kerala and Sri Lanka. Tolerates slightly brackish water. Peaceful and personable.'},
  green_chromide:       {name:'Green Chromide',                         tmin:72,tmax:86,pmin:7.5,pmax:8.5,gmin:10,gmax:25,bioload:4,size_in:12, min_gal:75,  level:'Intermediate', hard_reason:'Grows to 12 inches. Requires hard alkaline water (GH 10+, pH 7.5+). Can become aggressive when breeding.', note:'Large Indian cichlid from coastal lakes and estuaries. Tolerates brackish water. Needs hard alkaline conditions.'},
  striped_panchax:      {name:'Striped Panchax',                        tmin:72,tmax:82,pmin:6.0,pmax:7.5,gmin:4, gmax:15,bioload:1,size_in:4.0,min_gal:15,  level:'Beginner',     note:'Common Indian surface killifish. Males are brilliantly striped in gold and blue. Jumper — lid required. Eats mosquito larvae.'},
  gangetic_leaffish:    {name:'Gangetic Leaf Fish',                     tmin:72,tmax:82,pmin:6.5,pmax:7.5,gmin:5, gmax:15,bioload:3,size_in:4.0,min_gal:30,  level:'Advanced',     hard_reason:'Strict carnivore — usually refuses dry food entirely. Ambush predator that eats smaller fish. Slow-moving and easily outcompeted at feeding time.', eats_fish:true, note:'Mimics a dead leaf to ambush prey. From the Ganges basin. Needs live or meaty frozen food only.'},
  banded_leaffish:      {name:'Banded Leaf Fish',                       tmin:72,tmax:82,pmin:6.5,pmax:7.5,gmin:5, gmax:15,bioload:3,size_in:6.0,min_gal:30,  level:'Intermediate', hard_reason:'Prefers live or frozen food; accepts some pellets. Will eat very small fish. Needs hiding spots.', eats_fish:true, note:'Cichlid-like fish from India and SE Asia with bold banding. Peaceful with similar-sized tank mates.'},
  rainbow_snakehead:    {name:'Rainbow Snakehead',                      tmin:64,tmax:75,pmin:6.0,pmax:7.5,gmin:5, gmax:12,bioload:3,size_in:6.0,min_gal:30,  level:'Intermediate', hard_reason:'Predatory — will eat fish that fit in its mouth. Prefers cool water. Needs a very secure lid. Prefers live or meaty frozen food.', eats_fish:true, note:'Stunning colours from Northeast India. Cooler water species. Secure lid is essential.'},
  andrao_snakehead:     {name:'Andrao Snakehead',                       tmin:68,tmax:79,pmin:6.5,pmax:7.5,gmin:5, gmax:12,bioload:2,size_in:4.0,min_gal:20,  level:'Intermediate', hard_reason:'Predatory — will eat small fish. Needs live or meaty frozen food. Tight lid required.', eats_fish:true, note:'Dwarf snakehead from Northeast India. Brilliant blue-orange colouration. Best as a species tank or with large robust fish.'},
  gold_spot_snakehead:  {name:'Gold Spot Snakehead',                    tmin:64,tmax:75,pmin:6.5,pmax:7.5,gmin:4, gmax:12,bioload:4,size_in:12, min_gal:55,  level:'Advanced',     hard_reason:'Grows to 12 inches. Highly predatory — eats anything that fits in its mouth. Requires a large tank with a very secure lid. Cooler water species from Assam.', eats_fish:true, note:'Striking blue body with gold spots. From Assam, India. Needs a large tank with a very secure lid.'},
  brown_snakehead:      {name:'Brown Snakehead',                        tmin:68,tmax:79,pmin:6.0,pmax:7.5,gmin:4, gmax:12,bioload:3,size_in:6.0,min_gal:30,  level:'Intermediate', hard_reason:'Predatory — will eat smaller fish. Prefers live or meaty frozen food. Tight lid required.', eats_fish:true, note:'Widespread South Asian snakehead. More heat-tolerant than rainbow snakehead. Tight lid required.'},
  solar_catfish:        {name:'Solar Catfish',                          tmin:72,tmax:82,pmin:6.5,pmax:7.5,gmin:5, gmax:15,bioload:4,size_in:12, min_gal:55,  level:'Intermediate', hard_reason:'Grows to 12 inches. Nocturnal — rarely seen in the day. Will eat small fish that fit in its mouth.', eats_fish:true, note:'From the Western Ghats (Kerala/Karnataka). Olive body with a bold black shoulder spot. Hardy but grows large.'},
  striped_dwarf_catfish:{name:'Striped Dwarf Catfish',                  tmin:72,tmax:82,pmin:6.0,pmax:7.5,gmin:5, gmax:15,bioload:3,size_in:6.0,min_gal:30,  level:'Beginner',     note:'Common Indian catfish with horizontal dark stripes. Nocturnal scavenger. Hardy and adaptable community fish.'},
  tengara_catfish:      {name:'Tengara Catfish',                        tmin:72,tmax:82,pmin:6.0,pmax:7.5,gmin:5, gmax:15,bioload:2,size_in:4.0,min_gal:20,  level:'Beginner',     note:'Smaller Indian Mystus catfish with a row of dark spots along the body. Peaceful nocturnal scavenger.'},
  garra:                {name:'Garra (Stone Lapper)',                   tmin:64,tmax:77,pmin:6.5,pmax:7.5,gmin:5, gmax:15,bioload:2,size_in:4.0,min_gal:30,  level:'Beginner',     note:'Indian stream fish that grazes algae and biofilm from rocks. Needs moderate flow and oxygenation. Can be mildly territorial with own kind.'},
  indian_puffer:        {name:'Indian Puffer',                          tmin:68,tmax:82,pmin:7.0,pmax:8.0,gmin:8, gmax:20,bioload:2,size_in:3.0,min_gal:15,  level:'Intermediate', hard_reason:'Aggressive fin nipper — attacks tank mates regardless of size. Eats snails and shrimp. Best kept alone or with large robust fish only.',note:'Species tank recommended. Needs live snails or shellfish to wear down constantly-growing teeth. Tolerates slightly brackish water.',
    incompat:{betta:'Indian puffers bite betta fins.',guppy:'Indian puffers nip guppy fins and tails.',endlers_livebearer:'Indian puffers nip fins of small livebearers.',angelfish:'Indian puffers bite at flowing fins.',neon_tetra:'Indian puffers nip at small schooling fish.',cardinal_tetra:'Indian puffers nip at small schooling fish.',cherry_shrimp:'Indian puffers eat shrimp.',amano_shrimp:'Indian puffers eat shrimp.',ghost_shrimp:'Indian puffers eat shrimp.',blue_velvet_shrimp:'Indian puffers eat shrimp.',snowball_shrimp:'Indian puffers eat shrimp.',crystal_shrimp:'Indian puffers eat shrimp.',bamboo_shrimp:'Indian puffers eat shrimp.',nerite_snail:'Indian puffers eat snails.',mystery_snail:'Indian puffers eat snails.',trumpet_snail:'Indian puffers eat snails.',ramshorn_snail:'Indian puffers eat snails.',assassin_snail:'Indian puffers eat snails.'}},
  giant_gourami:        {name:'Giant Gourami',              tmin:68,tmax:86,pmin:6.5,pmax:8.0,gmin:5, gmax:25,bioload:5,size_in:24, min_gal:200,level:'Intermediate', hard_reason:'Grows to 2 feet and lives 20+ years. Requires a pond or enormous tank. Will eat any fish or invertebrate small enough to fit in its mouth.',note:'Can reach 2 feet. Highly intelligent and recognises its owner. Needs pond-sized setup long term.',
    incompat:{neon_tetra:'Giant gouramis eat small fish like neon tetras.',cardinal_tetra:'Giant gouramis eat small tetras.',ember_tetra:'Giant gouramis eat tiny fish.',chili_rasbora:'Giant gouramis eat micro fish.',guppy:'Giant gouramis eat small fish like guppies.',endlers_livebearer:'Giant gouramis eat small livebearers.',cherry_shrimp:'Giant gouramis eat shrimp.',amano_shrimp:'Giant gouramis eat shrimp.',ghost_shrimp:'Giant gouramis eat shrimp.',blue_velvet_shrimp:'Giant gouramis eat shrimp.',snowball_shrimp:'Giant gouramis eat shrimp.',crystal_shrimp:'Giant gouramis eat shrimp.',sparkling_gourami:'Giant gouramis eat tiny fish like sparkling gouramis.',celestial_pearl_danio:'Giant gouramis eat nano fish.'}},
  common_pleco:         {name:'Common Pleco',               tmin:72,tmax:82,pmin:6.5,pmax:7.5,gmin:5, gmax:20,bioload:5,size_in:24, min_gal:100,level:'Intermediate', hard_reason:'Sold at 2-3 inches but grows to 24 inches with an enormous bioload. Most home aquariums cannot house a full-grown specimen long term.',note:'The "janitor fish." Grows enormous — most end up rehomed. Needs driftwood in diet.'},
  // --- Snails ---
  assassin_snail:       {name:'Assassin Snail',        tmin:70,tmax:80,pmin:7.0,pmax:8.0,gmin:5, gmax:15,bioload:1,size_in:1,  min_gal:10,  level:'Beginner',     inv:true, note:'Hunts and eats pest snails. Peaceful with fish and shrimp.'},
  trumpet_snail:        {name:'Malaysian Trumpet Snail',tmin:65,tmax:82,pmin:7.0,pmax:8.0,gmin:5, gmax:20,bioload:1,size_in:1,  min_gal:5,   level:'Beginner',     inv:true, note:'Burrows in substrate and aerates it. Multiplies quickly if overfed.'},
  ramshorn_snail:       {name:'Ramshorn Snail',         tmin:65,tmax:82,pmin:7.0,pmax:8.0,gmin:5, gmax:15,bioload:1,size_in:1,  min_gal:5,   level:'Beginner',     inv:true, note:'Eats algae and decaying plant matter. Can multiply rapidly if overfed.'},
  // --- Additional Snails ---
  zebra_nerite:          {name:'Zebra Nerite Snail',        tmin:72,tmax:82,pmin:6.5,pmax:8.0,gmin:6, gmax:15,bioload:1,size_in:1,  min_gal:5,  level:'Beginner',     inv:true, note:'Black and yellow zigzag stripes. Excellent algae eater. Cannot breed in freshwater.'},
  horned_nerite:         {name:'Horned Nerite Snail',       tmin:72,tmax:82,pmin:7.0,pmax:8.0,gmin:8, gmax:20,bioload:1,size_in:0.7,min_gal:5,  level:'Beginner',     inv:true, note:'Tiny nerite with spiky shell horns. Great for nano tanks. Cannot breed in freshwater.'},
  red_racer_nerite:      {name:'Red Racer Nerite',          tmin:72,tmax:82,pmin:7.0,pmax:8.0,gmin:6, gmax:15,bioload:1,size_in:0.7,min_gal:5,  level:'Beginner',     inv:true, note:'Red shell with black stripes. Excellent algae eater. Cannot breed in freshwater.'},
  rabbit_snail:          {name:'Rabbit Snail',              tmin:77,tmax:86,pmin:7.0,pmax:8.0,gmin:5, gmax:15,bioload:1,size_in:3,  min_gal:10, level:'Beginner',     inv:true, note:'Long pointed shell from Sulawesi. Live-bearing. Slow moving and very peaceful.'},
  black_devil_snail:     {name:'Black Devil Snail',         tmin:72,tmax:82,pmin:7.0,pmax:8.5,gmin:8, gmax:20,bioload:1,size_in:2.5,min_gal:10, level:'Beginner',     inv:true, note:'Jet black elongated shell. Burrowing snail that aerates substrate. Common in Indian stores.'},
  pagoda_snail:          {name:'Pagoda Snail',              tmin:72,tmax:82,pmin:7.0,pmax:8.0,gmin:8, gmax:20,bioload:1,size_in:3,  min_gal:20, level:'Intermediate', inv:true, hard_reason:'Needs clean well-oxygenated water with good flow. Does not tolerate stagnant or low-oxygen conditions.',note:'Ornate ridged shell. Grazes algae and biofilm. Needs good water flow.'},
  spike_apple_snail:     {name:'Spike-topped Apple Snail',  tmin:64,tmax:82,pmin:6.5,pmax:8.0,gmin:5, gmax:25,bioload:2,size_in:3,  min_gal:10, level:'Beginner',     inv:true, note:'Plant-safe apple snail. Eats algae and leftovers, not healthy plants. Lays eggs above waterline.'},
  giant_apple_snail:     {name:'Giant Apple Snail',         tmin:64,tmax:82,pmin:6.5,pmax:8.0,gmin:5, gmax:25,bioload:2,size_in:4,  min_gal:20, level:'Beginner',     inv:true, hard_reason:'Will consume most aquarium plants including tough ones. Best in fish-only setups or ponds.',note:'Very large. Eats live plants — not for planted tanks. Lays bright pink egg clusters above waterline.'},
  trapdoor_snail:        {name:'Trapdoor Snail',            tmin:60,tmax:78,pmin:7.0,pmax:8.0,gmin:5, gmax:20,bioload:1,size_in:2,  min_gal:10, level:'Beginner',     inv:true, note:'Live-bearing. Hard operculum seals the shell when threatened. Peaceful scavenger.'},
  bladder_snail:         {name:'Bladder Snail',             tmin:65,tmax:82,pmin:7.0,pmax:8.0,gmin:3, gmax:20,bioload:1,size_in:0.5,min_gal:5,  level:'Beginner',     inv:true, note:'Common hitchhiker. Excellent cleanup crew — eats algae, detritus, and decaying matter. Reproduces quickly.'},
  pond_snail:            {name:'Pond Snail',                tmin:60,tmax:82,pmin:6.5,pmax:8.5,gmin:3, gmax:25,bioload:1,size_in:1,  min_gal:5,  level:'Beginner',     inv:true, note:'Very common in Indian fish stores. Hardy cleanup crew. Multiplies rapidly if overfed.'},
  ivory_mystery:         {name:'Ivory Mystery Snail',       tmin:72,tmax:82,pmin:7.0,pmax:8.0,gmin:5, gmax:15,bioload:1,size_in:2,  min_gal:5,  level:'Beginner',     inv:true, note:'Creamy white color form of the mystery snail. Peaceful and plant-safe. Supplement calcium.'},
  gold_mystery:          {name:'Gold Mystery Snail',        tmin:72,tmax:82,pmin:7.0,pmax:8.0,gmin:5, gmax:15,bioload:1,size_in:2,  min_gal:5,  level:'Beginner',     inv:true, note:'Bright golden-yellow color form of the mystery snail. Peaceful and plant-safe. Supplement calcium.'},
  chocolate_rabbit_snail:{name:'Chocolate Rabbit Snail',   tmin:77,tmax:86,pmin:7.0,pmax:8.0,gmin:5, gmax:15,bioload:1,size_in:3,  min_gal:10, level:'Beginner',     inv:true, note:'Brown-shelled rabbit snail variant. Live-bearing. Slow and peaceful. Warm water required.'},
  winged_nerite:         {name:'Winged Nerite Snail',       tmin:72,tmax:82,pmin:7.0,pmax:8.0,gmin:6, gmax:15,bioload:1,size_in:1,  min_gal:5,  level:'Beginner',     inv:true, note:'Nerite with flared shell wings. Excellent algae eater. Cannot breed in freshwater.'},
  // --- Shrimp (Neocaridina colour variants) ---
  blue_dream_shrimp:          {min_fish:6, name:'Blue Dream Shrimp',         tmin:65,tmax:80,pmin:6.5,pmax:8.0,gmin:4, gmax:18,bioload:1,size_in:1,  min_gal:5,  level:'Beginner',     inv:true, note:'Neocaridina variant. Deep sapphire blue. Same care as Cherry Shrimp. Colony breeds readily in stable water.'},
  yellow_shrimp:              {min_fish:6, name:'Yellow Shrimp',              tmin:65,tmax:80,pmin:6.5,pmax:8.0,gmin:4, gmax:18,bioload:1,size_in:1,  min_gal:5,  level:'Beginner',     inv:true, note:'Neocaridina variant. Bright solid yellow. Same care as Cherry Shrimp. Great contrast in planted tanks.'},
  orange_sakura_shrimp:       {min_fish:6, name:'Orange Sakura Shrimp',       tmin:65,tmax:80,pmin:6.5,pmax:8.0,gmin:4, gmax:18,bioload:1,size_in:1,  min_gal:5,  level:'Beginner',     inv:true, note:'Neocaridina variant. Vivid orange. Same care as Cherry Shrimp.'},
  green_jade_shrimp:          {min_fish:6, name:'Green Jade Shrimp',          tmin:65,tmax:80,pmin:6.5,pmax:8.0,gmin:4, gmax:18,bioload:1,size_in:1,  min_gal:5,  level:'Beginner',     inv:true, note:'Neocaridina variant. Olive to dark green. Same care as Cherry Shrimp. Rarer and striking in planted tanks.'},
  black_rose_shrimp:          {min_fish:6, name:'Black Rose Shrimp',          tmin:65,tmax:80,pmin:6.5,pmax:8.0,gmin:4, gmax:18,bioload:1,size_in:1,  min_gal:5,  level:'Beginner',     inv:true, note:'Neocaridina variant. Deep black to dark charcoal. Same care as Cherry Shrimp.'},
  bloody_mary_shrimp:         {min_fish:6, name:'Bloody Mary Shrimp',         tmin:65,tmax:80,pmin:6.5,pmax:8.0,gmin:4, gmax:18,bioload:1,size_in:1,  min_gal:5,  level:'Beginner',     inv:true, note:'Neocaridina variant. Deep translucent red — deeper than Cherry Shrimp. Same care.'},
  orange_rili_shrimp:         {min_fish:6, name:'Orange Rili Shrimp',         tmin:65,tmax:80,pmin:6.5,pmax:8.0,gmin:4, gmax:18,bioload:1,size_in:1,  min_gal:5,  level:'Beginner',     inv:true, note:'Neocaridina variant. Orange head and tail with clear mid-section. Same care as Cherry Shrimp.'},
  red_rili_shrimp:            {min_fish:6, name:'Red Rili Shrimp',            tmin:65,tmax:80,pmin:6.5,pmax:8.0,gmin:4, gmax:18,bioload:1,size_in:1,  min_gal:5,  level:'Beginner',     inv:true, note:'Neocaridina variant. Red head and tail with clear middle band. Same care as Cherry Shrimp.'},
  blue_rili_shrimp:           {min_fish:6, name:'Blue Rili Shrimp',           tmin:65,tmax:80,pmin:6.5,pmax:8.0,gmin:4, gmax:18,bioload:1,size_in:1,  min_gal:5,  level:'Beginner',     inv:true, note:'Neocaridina variant. Blue head and tail with transparent band. Same care as Cherry Shrimp.'},
  chocolate_shrimp:           {min_fish:6, name:'Chocolate Shrimp',           tmin:65,tmax:80,pmin:6.5,pmax:8.0,gmin:4, gmax:18,bioload:1,size_in:1,  min_gal:5,  level:'Beginner',     inv:true, note:'Neocaridina variant. Rich brown to chocolate coloration. Same care as Cherry Shrimp. Very hardy.'},
  // --- Shrimp (Caridina Taiwan Bee / King Kong) ---
  blue_bolt_shrimp:           {min_fish:6, name:'Blue Bolt Shrimp',           tmin:68,tmax:74,pmin:5.8,pmax:6.8,gmin:4, gmax:6, bioload:1,size_in:1,  min_gal:10, level:'Advanced',     inv:true, hard_reason:'Requires RO water remineralised to GH 4-6, KH near 0. Any parameter swing can cause mass loss.',note:'Caridina variant. White with vivid blue overlay. Demanding — RO water and strict parameters essential.'},
  black_king_kong_shrimp:     {min_fish:6, name:'Black King Kong Shrimp',     tmin:68,tmax:74,pmin:5.8,pmax:6.8,gmin:4, gmax:6, bioload:1,size_in:1,  min_gal:10, level:'Advanced',     inv:true, hard_reason:'Requires RO water remineralised to GH 4-6. Nitrate above 10 ppm can cause mass loss.',note:'Caridina variant. Solid black with white markings. Among the most striking and demanding shrimp.'},
  shadow_panda_shrimp:        {min_fish:6, name:'Shadow Panda Shrimp',        tmin:68,tmax:74,pmin:5.8,pmax:6.8,gmin:4, gmax:6, bioload:1,size_in:1,  min_gal:10, level:'Advanced',     inv:true, hard_reason:'Requires RO water. pH and TDS must be tightly controlled.',note:'Caridina variant. Black with bold white patches. Cross between panda and king kong lines.'},
  pinto_shrimp:               {min_fish:6, name:'Pinto Shrimp',               tmin:68,tmax:74,pmin:5.8,pmax:6.8,gmin:4, gmax:6, bioload:1,size_in:1,  min_gal:10, level:'Advanced',     inv:true, hard_reason:'Requires RO water remineralised to precise GH. Sensitive to ammonia, nitrite, and nitrate.',note:'Caridina variant. Black and white spotted pattern. High-grade Taiwan Bee cross.'},
  super_tiger_shrimp:         {min_fish:6, name:'Super Tiger Shrimp',         tmin:68,tmax:74,pmin:6.0,pmax:7.2,gmin:4, gmax:8, bioload:1,size_in:1,  min_gal:10, level:'Intermediate', inv:true, hard_reason:'Needs softer, slightly acidic water. More demanding than standard Tiger Shrimp.',note:'Caridina variant. Dense black tiger striping on orange body. Needs soft slightly acidic water.'},
  // --- Shrimp (Caridina Tiger) ---
  blue_tiger_shrimp:          {min_fish:6, name:'Blue Tiger Shrimp',          tmin:68,tmax:76,pmin:6.0,pmax:7.2,gmin:4, gmax:8, bioload:1,size_in:1,  min_gal:10, level:'Intermediate', inv:true, hard_reason:'Needs softer, slightly acidic water and stable parameters.',note:'Caridina variant. Blue body with dark horizontal stripes. Soft slightly acidic water needed.'},
  orange_tiger_shrimp:        {min_fish:6, name:'Orange Tiger Shrimp',        tmin:68,tmax:76,pmin:6.0,pmax:7.2,gmin:4, gmax:8, bioload:1,size_in:1,  min_gal:10, level:'Intermediate', inv:true, hard_reason:'Needs softer, slightly acidic water.',note:'Caridina variant. Vivid orange body with dark stripes. Soft, slightly acidic water needed.'},
  red_fancy_tiger_shrimp:     {min_fish:6, name:'Red Fancy Tiger Shrimp',     tmin:68,tmax:76,pmin:6.0,pmax:7.2,gmin:4, gmax:8, bioload:1,size_in:1,  min_gal:10, level:'Intermediate', inv:true, hard_reason:'Needs soft slightly acidic water.',note:'Caridina variant. Red with tiger stripe pattern. Cross of crystal red and tiger lines.'},
  // --- Shrimp (other species) ---
  vampire_shrimp:             {name:'Vampire Shrimp',             tmin:72,tmax:82,pmin:6.5,pmax:7.5,gmin:4, gmax:12,bioload:1,size_in:3,  min_gal:20, level:'Intermediate', inv:true, hard_reason:'Filter feeder — needs fine suspended food (powdered food or liquid fry food) or will slowly starve.',note:'Atya gabonensis. Large blue-grey fan-feeding shrimp. Fans current to catch microparticles. Peaceful.'},
  whisker_shrimp:             {name:'Whisker Shrimp',             tmin:72,tmax:82,pmin:6.5,pmax:8.0,gmin:4, gmax:15,bioload:1,size_in:2,  min_gal:10, level:'Beginner',     inv:true, note:'Macrobrachium lanchesteri. Clear/pale with long white antennae. More assertive than Neocaridina — may catch very small fry. Best with medium-sized tank mates.'},
  babaulti_shrimp:            {min_fish:6, name:'Babaulti Shrimp',            tmin:68,tmax:80,pmin:6.5,pmax:7.5,gmin:4, gmax:12,bioload:1,size_in:1,  min_gal:5,  level:'Beginner',     inv:true, note:'Caridina babaulti. Indian native shrimp. Green, striped, or yellow forms. Hardier than Taiwan Bee types. Good entry point into Caridina keeping.'},
  malawa_shrimp:              {min_fish:6, name:'Malawa Shrimp',              tmin:68,tmax:78,pmin:6.5,pmax:7.5,gmin:4, gmax:10,bioload:1,size_in:1,  min_gal:5,  level:'Intermediate', inv:true, hard_reason:'Needs slightly acidic to neutral water. Less tolerant of hard water than Neocaridina.',note:'Caridina spinata from Sulawesi. Orange with dark markings. Needs clean, stable, moderately soft water.'},
  sulawesi_cardinal_shrimp:   {min_fish:6, name:'Sulawesi Cardinal Shrimp',   tmin:78,tmax:86,pmin:7.5,pmax:8.5,gmin:6, gmax:14,bioload:1,size_in:1,  min_gal:10, level:'Advanced',     inv:true, hard_reason:'Requires warm, alkaline water matching its native Sulawesi lake habitat. Zero tolerance for ammonia, nitrite, or nitrate.',note:'Caridina dennerli. Brilliant red with white spots. Stunning but very demanding. Opposite water to other Caridina.'},
  // --- Algae Eaters (small plecos) ---
  rubber_lip_pleco:           {name:'Rubber Lip Pleco',           tmin:71,tmax:78,pmin:6.5,pmax:8.0,gmin:4, gmax:18,bioload:2,size_in:5,  min_gal:25, level:'Beginner',     note:'Chaetostoma sp. Stays under 5 inches. Excellent algae grazer on glass and rocks. Cooler water preference — do not keep above 25°C long-term.'},
  clown_pleco:                {name:'Clown Pleco',                tmin:73,tmax:82,pmin:6.5,pmax:7.5,gmin:4, gmax:15,bioload:2,size_in:4,  min_gal:20, level:'Beginner',     note:'Panaqolus maccus. Small pleco, stays under 4 inches. Needs driftwood to rasp. Good algae and biofilm grazer.'},
  albino_bristlenose_pleco:   {name:'Albino Bristlenose Pleco',   tmin:72,tmax:82,pmin:6.5,pmax:7.5,gmin:4, gmax:18,bioload:2,size_in:5,  min_gal:20, level:'Beginner',     note:'Ancistrus sp. albino form. Pale yellow-white with pink eyes. Same care as standard Bristlenose Pleco. Excellent tank-bred algae grazer.'},
  longfin_bristlenose_pleco:  {name:'Longfin Bristlenose Pleco',  tmin:72,tmax:82,pmin:6.5,pmax:7.5,gmin:4, gmax:18,bioload:2,size_in:5,  min_gal:20, level:'Beginner',     note:'Ancistrus sp. longfin form. Same care as standard Bristlenose Pleco but with extended, flowing fins. Hardy and excellent algae grazer.'},
  parotocinclus:              {min_fish:4, name:'Parotocinclus',              tmin:72,tmax:82,pmin:6.5,pmax:7.5,gmin:4, gmax:15,bioload:1,size_in:1.5,min_gal:10, level:'Beginner',     note:'Parotocinclus sp. Dwarf sucker catfish related to Otocinclus. Grazes algae from glass and leaves. Peaceful. Good alternative when Otocinclus are unavailable.'},
  pitbull_pleco:              {name:'Pitbull Pleco',              tmin:70,tmax:80,pmin:6.5,pmax:7.5,gmin:4, gmax:15,bioload:1,size_in:2.5,min_gal:15, level:'Beginner',     note:'Parotocinclus jumbo. Stays under 2.5 inches. Excellent algae grazer on glass. More robust than Otocinclus. Good community fish.'},
  whiptail_catfish:           {name:'Whiptail Catfish',           tmin:72,tmax:82,pmin:6.5,pmax:8.0,gmin:4, gmax:15,bioload:1,size_in:6,  min_gal:25, level:'Beginner',     note:'Rineloricaria sp. Slender, flattened body. Clings to surfaces and grazes algae and biofilm. Peaceful. Needs smooth substrate and driftwood.'},
  // --- Algae Eaters (medium/large plecos) ---
  snowball_pleco:             {name:'Snowball Pleco',             tmin:72,tmax:82,pmin:5.5,pmax:7.0,gmin:2, gmax:12,bioload:2,size_in:5.5,min_gal:25, level:'Intermediate', hard_reason:'Prefers soft acidic water. Sensitive to high nitrates. Primarily carnivorous — needs meaty foods.',note:'Hypancistrus sp. L102. Dark body with large white spots. Carnivore-leaning — supplement with meaty foods alongside algae wafers.'},
  zebra_pleco:                {name:'Zebra Pleco',                tmin:79,tmax:86,pmin:6.0,pmax:7.5,gmin:4, gmax:12,bioload:2,size_in:3.5,min_gal:20, level:'Advanced',     hard_reason:'Needs warm water (27-30°C), high oxygenation, and strong flow. Primarily carnivorous.',note:'Hypancistrus zebra L046. Striking black and white stripes. Needs warm, well-oxygenated, fast-flowing water.'},
  tiger_pleco:                {name:'Tiger Pleco',                tmin:73,tmax:82,pmin:6.0,pmax:7.5,gmin:4, gmax:15,bioload:2,size_in:5,  min_gal:30, level:'Intermediate', note:'Panaqolus sp. L002. Brown with dark tiger stripes. Wood-rasper — needs driftwood. Manageable size. Territorial toward other plecos.'},
  gold_nugget_pleco:          {name:'Gold Nugget Pleco',          tmin:73,tmax:79,pmin:5.5,pmax:7.0,gmin:2, gmax:10,bioload:3,size_in:9,  min_gal:50, level:'Intermediate', hard_reason:'Needs soft slightly acidic water. Sensitive to high nitrates and poor water flow.',note:'Baryancistrus xanthellus L018/L085/L177. Yellow-spotted dark body. Needs meaty foods in addition to algae and vegetables.'},
  blue_phantom_pleco:         {name:'Blue Phantom Pleco',         tmin:72,tmax:79,pmin:5.5,pmax:7.0,gmin:2, gmax:10,bioload:3,size_in:8,  min_gal:50, level:'Intermediate', hard_reason:'Needs soft acidic water and high oxygenation with strong flow.',note:'Hemiancistrus sp. L128. Blue-grey body with white spots. Needs well-oxygenated, fast-flowing, soft acidic water.'},
  green_phantom_pleco:        {name:'Green Phantom Pleco',        tmin:72,tmax:79,pmin:5.5,pmax:7.0,gmin:2, gmax:10,bioload:3,size_in:8,  min_gal:50, level:'Intermediate', hard_reason:'Needs soft acidic water and high oxygenation.',note:'Hemiancistrus subviridis L200. Olive green with yellow spots. Requires strong flow and soft acidic water.'},
  blue_eyed_pleco:            {name:'Blue-Eyed Pleco',            tmin:72,tmax:79,pmin:6.0,pmax:7.5,gmin:2, gmax:10,bioload:3,size_in:12, min_gal:75, level:'Advanced',     hard_reason:'Large, needs very clean water and driftwood. Sensitive to warm water and low oxygen.',note:'Panaque cochliodon. Large Colombian pleco with striking blue eyes. Cool, oxygenated water and plenty of driftwood required.'},
  chocolate_pleco:            {name:'Chocolate Pleco',            tmin:72,tmax:82,pmin:6.0,pmax:7.5,gmin:4, gmax:15,bioload:3,size_in:8,  min_gal:50, level:'Intermediate', note:'Pterygoplichthys joselimaianus. Brown with intricate dark pattern. Moderate size. Grazes algae and needs vegetables supplemented in diet.'},
  spotted_pleco:              {name:'Spotted Pleco',              tmin:72,tmax:82,pmin:6.0,pmax:7.5,gmin:4, gmax:15,bioload:3,size_in:9,  min_gal:50, level:'Beginner',     note:'Pterygoplichthys multiradiatus. Large, spotted pattern. Good algae grazer on glass and substrate. Needs vegetables in diet.'},
  sailfin_pleco:              {name:'Sailfin Pleco',              tmin:70,tmax:80,pmin:6.5,pmax:8.0,gmin:4, gmax:18,bioload:5,size_in:19, min_gal:150,level:'Beginner',     note:'Pterygoplichthys gibbiceps. Dramatic sail-like dorsal fin. Grows very large — only suitable for large aquariums or outdoor ponds.'},
  royal_pleco:                {name:'Royal Pleco',                tmin:72,tmax:82,pmin:6.5,pmax:7.5,gmin:4, gmax:15,bioload:4,size_in:17, min_gal:120,level:'Intermediate', note:'Panaque nigrolineatus. Grows very large (up to 17 inches). Heavy wood-rasper. Produces enormous waste — oversized filtration required.'},
  // --- Algae Eaters (hillstream loaches & other) ---
  sewellia_loach:             {name:'Sewellia Loach',             tmin:65,tmax:75,pmin:6.5,pmax:7.5,gmin:4, gmax:12,bioload:1,size_in:2.5,min_gal:15, level:'Intermediate', hard_reason:'Needs strong flow, high oxygenation, and cool water. Does not tolerate warm stagnant water.',note:'Sewellia lineolata. Butterfly hillstream loach. Flattened body with spotted pattern. Suctions to rocks. Grazes algae and biofilm.'},
  gastromyzon_loach:          {name:'Gastromyzon Loach',          tmin:65,tmax:75,pmin:6.5,pmax:7.5,gmin:4, gmax:12,bioload:1,size_in:2.5,min_gal:15, level:'Intermediate', hard_reason:'Needs strong water movement, high dissolved oxygen, and cool temperature.',note:'Gastromyzon sp. Borneo hillstream loach. Clings to rocks in fast streams. Excellent biofilm and algae grazer.'},
  reticulated_hillstream_loach:{name:'Reticulated Hillstream Loach',tmin:65,tmax:75,pmin:6.5,pmax:7.5,gmin:4,gmax:12,bioload:1,size_in:3,min_gal:20,  level:'Intermediate', hard_reason:'Requires strong flow, high oxygenation, and cool water.',note:'Sewellia sp. reticulate. Intricate reticulated pattern. Same hillstream care as Sewellia lineolata.'},
  chinese_algae_eater:        {name:'Chinese Algae Eater',        tmin:72,tmax:82,pmin:6.0,pmax:8.0,gmin:4, gmax:18,bioload:2,size_in:10, min_gal:40, level:'Intermediate', hard_reason:'Becomes aggressive with age and may attack flat-bodied tank mates (angels, discus, goldfish). Juveniles graze algae well; adults switch to fish slime coats.',note:'Gyrinocheilus aymonieri. Excellent juvenile algae grazer. Becomes territorial with age — best kept alone of its kind.'},
  florida_flagfish:           {name:'Florida Flagfish',           tmin:66,tmax:78,pmin:6.5,pmax:8.0,gmin:4, gmax:18,bioload:1,size_in:2.5,min_gal:10, level:'Beginner',     note:'Jordanella floridae. American livebearer with patriotic red and blue striping on males. Excellent hair algae and thread algae eater. Males may be aggressive to small or long-finned fish.'},
  rosy_loach:                 {min_fish:6, name:'Rosy Loach',     tmin:65,tmax:78,pmin:6.5,pmax:7.5,gmin:4, gmax:12,bioload:1,size_in:1,  min_gal:10, level:'Beginner',     note:'Tubanates tuberosus. Tiny nano loach. Grazes biofilm and soft algae. Very peaceful — perfect for nano tanks with shrimp. Best in groups of 6+.'},
  // --- Livebearers (Molly variants) ---
  black_molly:                {min_fish:3, name:'Black Molly',                tmin:72,tmax:82,pmin:7.0,pmax:8.5,gmin:10,gmax:30,bioload:2,size_in:3,  min_gal:10, level:'Beginner',     note:'Poecilia sphenops var. Pure black. Hardy and adaptable. Tolerates slightly brackish water. Good algae grazer. Keep 1M:3F.'},
  dalmatian_molly:            {min_fish:3, name:'Dalmatian Molly',            tmin:72,tmax:82,pmin:7.0,pmax:8.5,gmin:10,gmax:30,bioload:2,size_in:3,  min_gal:10, level:'Beginner',     note:'Poecilia sphenops var. White with irregular black spots. Same care as standard Molly.'},
  gold_molly:                 {min_fish:3, name:'Gold Molly',                 tmin:72,tmax:82,pmin:7.0,pmax:8.5,gmin:10,gmax:30,bioload:2,size_in:3,  min_gal:10, level:'Beginner',     note:'Poecilia sphenops var. Golden-orange coloration. Same care as standard Molly. Very hardy.'},
  balloon_molly:              {min_fish:3, name:'Balloon Molly',              tmin:72,tmax:82,pmin:7.0,pmax:8.5,gmin:10,gmax:30,bioload:2,size_in:2.5,min_gal:10, level:'Beginner',     note:'Poecilia sphenops var. Rounded, balloon-like body. Same care as standard Molly.'},
  sailfin_molly:              {min_fish:3, name:'Sailfin Molly',              tmin:72,tmax:82,pmin:7.0,pmax:8.5,gmin:10,gmax:30,bioload:2,size_in:5,  min_gal:30, level:'Beginner',     note:'Poecilia latipinna/velifera. Dramatic large dorsal fin on males. Grows larger than shortfin molly. Tolerates slightly brackish water.'},
  lyretail_molly:             {min_fish:3, name:'Lyretail Molly',             tmin:72,tmax:82,pmin:7.0,pmax:8.5,gmin:10,gmax:30,bioload:2,size_in:3,  min_gal:10, level:'Beginner',     note:'Poecilia sphenops var. Extended lyretail fin. Available in many colours. Same care as standard Molly.'},
  // --- Livebearers (Platy variants) ---
  sunset_platy:               {min_fish:3, name:'Sunset Platy',               tmin:65,tmax:80,pmin:7.0,pmax:8.0,gmin:10,gmax:28,bioload:1,size_in:2.5,min_gal:10, level:'Beginner',     note:'Xiphophorus maculatus var. Orange fading to yellow. Same care as standard Platy.'},
  blue_wag_platy:             {min_fish:3, name:'Blue Wag Platy',             tmin:65,tmax:80,pmin:7.0,pmax:8.0,gmin:10,gmax:28,bioload:1,size_in:2.5,min_gal:10, level:'Beginner',     note:'Xiphophorus maculatus var. Blue-grey body with solid black fins. Same care as standard Platy.'},
  highfin_platy:              {min_fish:3, name:'Highfin Platy',              tmin:65,tmax:80,pmin:7.0,pmax:8.0,gmin:10,gmax:28,bioload:1,size_in:2.5,min_gal:10, level:'Beginner',     note:'Xiphophorus maculatus var. Extended sail-like dorsal fin. Same care as standard Platy.'},
  mickey_mouse_platy:         {min_fish:3, name:'Mickey Mouse Platy',         tmin:65,tmax:80,pmin:7.0,pmax:8.0,gmin:10,gmax:28,bioload:1,size_in:2.5,min_gal:10, level:'Beginner',     note:'Xiphophorus maculatus var. Yellow-orange body with a distinctive Mickey Mouse silhouette on the tail base.'},
  // --- Livebearers (Swordtail variants) ---
  red_swordtail:              {min_fish:3, name:'Red Swordtail',              tmin:65,tmax:82,pmin:7.0,pmax:8.0,gmin:10,gmax:28,bioload:2,size_in:4,  min_gal:20, level:'Beginner',     note:'Xiphophorus hellerii var. Pure red. Same care as standard Swordtail. Males develop characteristic long lower tail sword.'},
  green_swordtail:            {min_fish:3, name:'Green Swordtail',            tmin:65,tmax:82,pmin:7.0,pmax:8.0,gmin:10,gmax:28,bioload:2,size_in:4,  min_gal:20, level:'Beginner',     note:'Xiphophorus hellerii. Original wild-type form with greenish-olive colouration and red lateral stripe. Base species of all swordtail varieties.'},
  pineapple_swordtail:        {min_fish:3, name:'Pineapple Swordtail',        tmin:65,tmax:82,pmin:7.0,pmax:8.0,gmin:10,gmax:28,bioload:2,size_in:4,  min_gal:20, level:'Beginner',     note:'Xiphophorus hellerii var. Yellow-orange with darker edge markings. Same care as standard Swordtail.'},
  highfin_swordtail:          {min_fish:3, name:'Highfin Swordtail',          tmin:65,tmax:82,pmin:7.0,pmax:8.0,gmin:10,gmax:28,bioload:2,size_in:4,  min_gal:20, level:'Beginner',     note:'Xiphophorus hellerii var. Extended dorsal fin alongside the classic sword tail. Same care as standard Swordtail.'},
  lyretail_swordtail:         {min_fish:3, name:'Lyretail Swordtail',         tmin:65,tmax:82,pmin:7.0,pmax:8.0,gmin:10,gmax:28,bioload:2,size_in:4,  min_gal:20, level:'Beginner',     note:'Xiphophorus hellerii var. Both upper and lower tail rays extended. Same care as standard Swordtail.'},
  // --- Livebearers (Guppy variants) ---
  moscow_guppy:               {min_fish:3, name:'Moscow Guppy',               tmin:72,tmax:82,pmin:6.5,pmax:8.0,gmin:4, gmax:18,bioload:1,size_in:2.5,min_gal:5,  level:'Beginner',     note:'Poecilia reticulata var. Moscow Blue strain. Males show deep iridescent blue. Same care as standard Guppy.'},
  tuxedo_guppy:               {min_fish:3, name:'Tuxedo Guppy',               tmin:72,tmax:82,pmin:6.5,pmax:8.0,gmin:4, gmax:18,bioload:1,size_in:2.5,min_gal:5,  level:'Beginner',     note:'Poecilia reticulata var. Contrasting dark rear half and lighter front. Classic ornamental strain.'},
  cobra_guppy:                {min_fish:3, name:'Cobra Guppy',                tmin:72,tmax:82,pmin:6.5,pmax:8.0,gmin:4, gmax:18,bioload:1,size_in:2.5,min_gal:5,  level:'Beginner',     note:'Poecilia reticulata var. Cobra/snakeskin pattern of vertical bars. Very popular variety in Indian fish shops.'},
  // --- Livebearers (specialist) ---
  halfbeak:                   {name:'Halfbeak',                   tmin:72,tmax:86,pmin:6.5,pmax:8.0,gmin:4, gmax:18,bioload:1,size_in:3,  min_gal:15, level:'Intermediate', hard_reason:'Needs a long tank for swimming. Males fight — keep only one male per tank.',note:'Dermogenys pusilla. Surface-swimming livebearer with distinctive long lower jaw. Males spar. Keep one male with multiple females.'},
  wrestling_halfbeak:         {name:'Wrestling Halfbeak',         tmin:72,tmax:82,pmin:6.5,pmax:7.5,gmin:2, gmax:12,bioload:1,size_in:3,  min_gal:15, level:'Intermediate', hard_reason:'Males wrestle aggressively using their lower jaws — one male per tank.',note:'Hemirhamphodon pogonognathus. Forest stream surface livebearer from Southeast Asia. Males spar with extended lower jaws.'},
  gambusia:                   {name:'Gambusia (Mosquitofish)',    tmin:50,tmax:84,pmin:6.5,pmax:8.5,gmin:4, gmax:30,bioload:1,size_in:2.5,min_gal:10, level:'Beginner',     note:'Gambusia affinis. Extremely hardy livebearer used globally for mosquito control. Males harass females heavily — keep more females. Can be aggressive toward slow-finned fish.'},
  limia:                      {min_fish:3, name:'Limia',          tmin:72,tmax:82,pmin:7.0,pmax:8.5,gmin:10,gmax:30,bioload:2,size_in:3.5,min_gal:20, level:'Intermediate', note:'Limia nigrofasciata. Caribbean livebearer. Males develop a distinctive humped back with age. Unusual and interesting alternative to mollies.'},
  xenotoca_eiseni:            {name:'Red-Tailed Goodeid',         tmin:65,tmax:75,pmin:7.0,pmax:8.0,gmin:8, gmax:20,bioload:2,size_in:3,  min_gal:20, level:'Intermediate', hard_reason:'Prefers cooler water than most livebearers. Males can be aggressive toward females and nip tank mates.',note:'Xenotoca eiseni. Mexican goodeid livebearer. Orange-red tail on males. Endangered in the wild. Cool-water species.'},
  pike_livebearer:            {name:'Pike Livebearer',            tmin:72,tmax:86,pmin:6.5,pmax:8.0,gmin:4, gmax:18,bioload:3,size_in:8,  min_gal:50, level:'Advanced',     eats_fish:true, hard_reason:'Predatory — will eat any fish it can fit in its mouth. Must be kept with fish too large to eat.',note:'Belonesox belizanus. Large predatory livebearer from Central America. Ambush predator. Keep with large, robust tank mates or species-only.'},
  // --- Turtles ---
  red_eared_slider:     {name:'Red-eared Slider',       tmin:72,tmax:80,pmin:6.5,pmax:8.0,gmin:5, gmax:20,bioload:5,size_in:12, min_gal:120, level:'Intermediate', eats_fish:true, hard_reason:'Grows to 10-12 inches and needs 120g+ as an adult. Requires a dry basking area with UVB lighting, a powerful external filter, and regular large water changes. Cannot be kept with fish.',note:'Semi-aquatic. Needs basking dock + UVB light. Very heavy bioload.'},
  indian_flapshell:     {name:'Indian Flapshell Turtle',tmin:72,tmax:82,pmin:6.5,pmax:8.0,gmin:5, gmax:20,bioload:4,size_in:9,  min_gal:75,  level:'Intermediate', eats_fish:true, hard_reason:'Soft-shelled turtle that can bite. Needs deep water, a basking area, and a powerful filter. Omnivore needing varied diet.',note:'Soft shell. Semi-aquatic. Needs deep water and basking area.'},
  painted_turtle:       {name:'Painted Turtle',         tmin:60,tmax:75,pmin:6.5,pmax:8.0,gmin:5, gmax:20,bioload:4,size_in:7,  min_gal:75,  level:'Intermediate', eats_fish:true, hard_reason:'Prefers cooler water. Needs basking area with UVB, powerful filtration, and varied diet including live food and vegetation.',note:'Cooler water turtle. Needs basking area and UVB lighting.'},
  // === Nano & Small Freshwater Additions ===
  // --- Rasboras ---
  emerald_eye_rasbora:        {min_fish:8,  name:'Emerald Eye Rasbora',        tmin:73,tmax:82,pmin:5.5,pmax:7.0,gmin:1,gmax:10,bioload:1,size_in:1.2,min_gal:10, level:'Intermediate', hard_reason:'Needs soft slightly acidic water; fades in hard alkaline conditions. Shy — does best in a densely planted tank.',note:'School of 8+. Stunning glowing green eye. Nano planted tank gem.',
    incompat:{angelfish:'Angelfish may eat small rasboras like the Emerald Eye Rasbora.'}},
  lambchop_rasbora:           {min_fish:6,  name:'Lambchop Rasbora',           tmin:73,tmax:82,pmin:5.5,pmax:7.5,gmin:1,gmax:10,bioload:1,size_in:1.5,min_gal:10, level:'Beginner',     note:'School of 6+. Triangular black patch on body — slimmer cousin of the Harlequin Rasbora. Very peaceful community fish.'},
  hengeli_rasbora:            {min_fish:8,  name:'Hengeli Rasbora',            tmin:72,tmax:82,pmin:5.5,pmax:7.0,gmin:1,gmax:8, bioload:1,size_in:1.2,min_gal:10, level:'Intermediate', hard_reason:'Prefers soft slightly acidic water. Colors fade in hard or alkaline conditions.',note:'School of 8+. Glowing copper-orange with a triangular black blotch. Peaceful nano fish.',
    incompat:{angelfish:'Angelfish may eat small nano rasboras.'}},
  phoenix_rasbora:            {min_fish:10, name:'Phoenix Rasbora',            tmin:73,tmax:82,pmin:4.0,pmax:6.5,gmin:1,gmax:5, bioload:1,size_in:0.7,min_gal:5,  level:'Intermediate', hard_reason:'Requires soft acidic water. Sensitive to hard water and high pH. Best in a mature well-planted nano tank.',note:'Micro fish (0.7 in). School of 10+. Brilliant red with black dots. Nano tank specialist.',
    incompat:{angelfish:'Angelfish will eat tiny micro fish like the Phoenix Rasbora.',tiger_barb:'Tiger barbs will stress and injure tiny micro fish.'}},
  mosquito_rasbora:           {min_fish:10, name:'Mosquito Rasbora',           tmin:73,tmax:82,pmin:4.0,pmax:7.0,gmin:1,gmax:8, bioload:1,size_in:0.8,min_gal:5,  level:'Intermediate', hard_reason:'Soft acidic water is strongly preferred. Sensitive to water quality changes. Easily outcompeted by larger or boisterous fish.',note:'Micro fish (0.8 in). School of 10+. Deep red body with black midline. Best in a species or nano planted tank.',
    incompat:{angelfish:'Angelfish will eat tiny micro rasboras.',tiger_barb:'Tiger barbs will harass and injure tiny micro fish.'}},
  dwarf_rasbora:              {min_fish:8,  name:'Dwarf Rasbora',              tmin:72,tmax:79,pmin:4.5,pmax:6.5,gmin:1,gmax:5, bioload:1,size_in:1.0,min_gal:5,  level:'Intermediate', hard_reason:'Requires soft acidic water. Not suitable for hard water setups.',note:'School of 8+. Small spotted body. Peaceful nano fish for planted tanks.',
    incompat:{angelfish:'Angelfish will eat nano-sized rasboras.'}},
  exclamation_point_rasbora:  {min_fish:10, name:'Exclamation Point Rasbora', tmin:72,tmax:79,pmin:4.0,pmax:6.5,gmin:1,gmax:5, bioload:1,size_in:0.6,min_gal:5,  level:'Advanced',     hard_reason:'One of the smallest aquarium fish. Strictly requires soft blackwater conditions. Easily outcompeted and stressed by any active or larger tank mate.',note:'Micro fish (0.6 in). School of 10+. Species or nano blackwater tank only.',
    incompat:{angelfish:'Far too small — angelfish will eat them.',tiger_barb:'Tiger barbs will kill tiny nano fish.',betta:'Bettas may attack fish this small.'}},
  scissortail_rasbora:        {min_fish:6,  name:'Scissortail Rasbora',        tmin:73,tmax:82,pmin:6.0,pmax:7.5,gmin:2,gmax:15,bioload:2,size_in:3.5,min_gal:20, level:'Beginner',     note:'School of 6+. Distinctive forked tail that opens and closes while swimming. Active, hardy, and peaceful.'},
  black_line_rasbora:         {min_fish:6,  name:'Black Line Rasbora',         tmin:73,tmax:82,pmin:5.5,pmax:7.5,gmin:1,gmax:15,bioload:1,size_in:2.5,min_gal:15, level:'Beginner',     note:'School of 6+. Bright red-orange front half with a vivid black lateral stripe. Hardy and peaceful. Underrated in the hobby.'},
  // --- Pencilfish ---
  golden_pencilfish:          {min_fish:6,  name:'Golden Pencilfish',          tmin:72,tmax:82,pmin:5.5,pmax:7.5,gmin:1,gmax:12,bioload:1,size_in:1.5,min_gal:10, level:'Beginner',     note:'School of 6+. Golden body with dark stripes. One of the easier pencilfish to keep. Peaceful community fish.'},
  dwarf_pencilfish:           {min_fish:6,  name:'Dwarf Pencilfish',           tmin:73,tmax:82,pmin:4.5,pmax:6.5,gmin:1,gmax:6, bioload:1,size_in:1.0,min_gal:5,  level:'Intermediate', hard_reason:'Needs soft acidic water. Very shy — easily stressed by boisterous tank mates. Best in a calm planted nano setup.',note:'Tiny (1 in). School of 6+. Brown and orange pattern. Nano planted tank specialist.'},
  three_lined_pencilfish:     {min_fish:6,  name:'Three-lined Pencilfish',     tmin:73,tmax:82,pmin:5.5,pmax:7.0,gmin:1,gmax:10,bioload:1,size_in:1.5,min_gal:10, level:'Intermediate', hard_reason:'Soft acidic water preferred. Shy species that may refuse dry food initially.',note:'School of 6+. Three horizontal dark stripes. Rests at odd angles. Peaceful community fish.'},
  coral_red_pencilfish:       {min_fish:8,  name:'Coral Red Pencilfish',       tmin:75,tmax:82,pmin:5.0,pmax:6.5,gmin:1,gmax:6, bioload:1,size_in:1.2,min_gal:10, level:'Advanced',     hard_reason:'Requires very soft acidic warm water. Males aggressive with each other — needs a large group and dense planting to spread aggression.',note:'Males brilliant red. School of 8+. One of the most stunning nano fish. Soft water essential.'},
  hockeystick_pencilfish:     {min_fish:6,  name:'Hockeystick Pencilfish',     tmin:73,tmax:82,pmin:5.5,pmax:7.5,gmin:2,gmax:12,bioload:1,size_in:2.0,min_gal:10, level:'Beginner',     note:'School of 6+. Distinctive 45-degree head-up swimming posture. Dark stripe bends at tail like a hockey stick. Peaceful and undemanding.'},
  // --- Tetras (small/nano) ---
  green_neon_tetra:           {min_fish:8,  name:'Green Neon Tetra',           tmin:75,tmax:82,pmin:4.5,pmax:6.5,gmin:1,gmax:6, bioload:1,size_in:0.9,min_gal:10, level:'Intermediate', hard_reason:'Even more demanding than the Neon Tetra. Strictly soft warm acidic water. Sensitive to any water quality lapse.',note:'School of 8+. Longer green iridescent line than neon tetra with no red patch. Soft water essential.',
    incompat:{angelfish:'Angelfish eat tiny tetras like the Green Neon.'}},
  black_phantom_tetra:        {min_fish:6,  name:'Black Phantom Tetra',        tmin:72,tmax:82,pmin:6.0,pmax:7.5,gmin:4,gmax:18,bioload:1,size_in:1.5,min_gal:10, level:'Beginner',     note:'School of 6+. Males develop flowing dark fins. Peaceful community fish. Easy to breed.'},
  red_phantom_tetra:          {min_fish:6,  name:'Red Phantom Tetra',          tmin:73,tmax:82,pmin:5.5,pmax:7.5,gmin:1,gmax:12,bioload:1,size_in:1.5,min_gal:10, level:'Beginner',     note:'School of 6+. Warm reddish-orange body with a black shoulder spot. Peaceful. Pairs beautifully with black phantom tetra.'},
  flame_tetra:                {min_fish:6,  name:'Flame Tetra',                tmin:73,tmax:82,pmin:5.5,pmax:7.5,gmin:4,gmax:18,bioload:1,size_in:1.5,min_gal:10, level:'Beginner',     note:'School of 6+. Brilliant flame-orange body. One of the first tetras kept in aquariums. Very hardy and peaceful.'},
  head_tail_light_tetra:      {min_fish:6,  name:'Head-and-Tail Light Tetra',  tmin:72,tmax:82,pmin:5.5,pmax:7.5,gmin:4,gmax:18,bioload:1,size_in:1.5,min_gal:10, level:'Beginner',     note:'School of 6+. Glowing copper spots at head and tail fin base. Very peaceful and adaptable. Good for beginners.'},
  bleeding_heart_tetra:       {min_fish:6,  name:'Bleeding Heart Tetra',       tmin:73,tmax:82,pmin:6.0,pmax:7.5,gmin:4,gmax:15,bioload:2,size_in:2.5,min_gal:20, level:'Intermediate', hard_reason:'Can be nippy toward long-finned fish. Males territorial with each other. Needs a larger group to spread aggression.',note:'School of 6+. Distinctive red heart spot on side. Males develop long flowing dorsal fin. Semi-aggressive among males.',
    incompat:{betta:'Bleeding heart tetras may nip betta fins.',guppy:'Bleeding heart tetras may nip long fins.',angelfish:'Bleeding heart tetras may nip angelfish fins.'}},
  diamond_tetra:              {min_fish:6,  name:'Diamond Tetra',              tmin:73,tmax:82,pmin:5.5,pmax:7.5,gmin:4,gmax:18,bioload:2,size_in:2.5,min_gal:15, level:'Beginner',     note:'School of 6+. Sparkles like a diamond under aquarium lighting. Males develop flowing fins. Peaceful and hardy.'},
  false_rummy_nose:           {min_fish:8,  name:'False Rummy Nose Tetra',     tmin:75,tmax:82,pmin:5.5,pmax:7.0,gmin:1,gmax:10,bioload:1,size_in:2.0,min_gal:20, level:'Intermediate', hard_reason:'Sensitive to water quality like the true rummy nose. Red head coloring is a live water parameter indicator.',note:'School of 8+. Hemigrammus bleheri. The most common rummy nose sold in stores. Brilliant red head intensifies in good water.'},
  penguin_tetra:              {min_fish:6,  name:'Penguin Tetra',              tmin:72,tmax:82,pmin:6.0,pmax:8.0,gmin:5,gmax:20,bioload:2,size_in:2.5,min_gal:15, level:'Beginner',     note:'School of 6+. Distinctive horizontal black line that bends down into the lower tail lobe like a penguin. Very adaptable and peaceful.'},
  blue_tetra:                 {min_fish:6,  name:'Blue Tetra',                 tmin:73,tmax:82,pmin:6.0,pmax:7.5,gmin:2,gmax:15,bioload:1,size_in:1.5,min_gal:10, level:'Beginner',     note:'School of 6+. Electric blue iridescent stripe along the body. Hardy and very peaceful. Underrated aquarium fish.'},
  // --- Danio / Microdevario (nano) ---
  erythromicron_danio:        {min_fish:8,  name:'Emerald Dwarf Danio',        tmin:68,tmax:75,pmin:7.0,pmax:8.0,gmin:8,gmax:15,bioload:1,size_in:0.8,min_gal:5,  level:'Intermediate', hard_reason:'Unusual among nano fish — needs hard alkaline water and cooler temperatures. Sensitive to warm water above 75F.',note:'Micro fish (0.8 in). School of 8+. Stunning iridescent blue body with orange stripes. Nano tank gem from Inle Lake, Myanmar.'},
  kubotai_microdevario:       {min_fish:10, name:'Neon Green Rasbora',         tmin:68,tmax:77,pmin:6.5,pmax:7.5,gmin:4,gmax:12,bioload:1,size_in:0.5,min_gal:5,  level:'Advanced',     hard_reason:'Extremely tiny. Needs a mature stable nano setup. Requires very fine live or frozen foods to thrive. Easily stressed.',note:'One of the smallest aquarium fish at 0.5 in. Neon green body. Species or nano tank only. School of 10+.',
    incompat:{angelfish:'Far too small — will be eaten by angelfish.',betta:'Bettas may attack fish this tiny.',tiger_barb:'Tiger barbs will kill fish this small.'}},
  // --- Corydoras (dwarf/nano) ---
  hastatus_cory:              {min_fish:6,  name:'Tail Spot Pygmy Cory',       tmin:68,tmax:78,pmin:6.0,pmax:7.5,gmin:2,gmax:15,bioload:1,size_in:1.0,min_gal:10, level:'Beginner',     note:'Tiny mid-water swimming cory (1 in). School of 6+. Swims in open water unlike most corydoras. White spot at base of tail.'},
  habrosus_cory:              {min_fish:6,  name:'Salt and Pepper Cory',       tmin:72,tmax:79,pmin:6.0,pmax:7.5,gmin:2,gmax:12,bioload:1,size_in:1.0,min_gal:10, level:'Beginner',     note:'Tiny bottom-dwelling cory (1 in). Group of 6+. Mottled grey-brown pattern. Perfect for nano planted tanks.'},
  // --- Loaches (small) ---
  dwarf_chain_loach:          {min_fish:6,  name:'Dwarf Chain Loach',          tmin:77,tmax:86,pmin:6.0,pmax:7.5,gmin:3,gmax:12,bioload:1,size_in:1.5,min_gal:15, level:'Intermediate', hard_reason:'Warm water needed year-round. Sensitive to low oxygen. Needs a group of 6+ or becomes shy and stressed.',note:'School of 6+. Intricate chain-link pattern. Playful and social. Eats snails. Warm water essential.',
    incompat:{nerite_snail:'Dwarf chain loaches eat snails.',mystery_snail:'Dwarf chain loaches eat snails.',assassin_snail:'Dwarf chain loaches eat snails.',ramshorn_snail:'Dwarf chain loaches eat snails.',trumpet_snail:'Dwarf chain loaches eat snails.'}},
  zebra_loach:                {min_fish:4,  name:'Zebra Loach',                tmin:72,tmax:79,pmin:6.5,pmax:7.5,gmin:5,gmax:15,bioload:2,size_in:3.0,min_gal:25, level:'Beginner',     note:'Group of 4+. Endemic to South India (Western Ghats). Bold black and white stripes. Active and peaceful.',
    incompat:{nerite_snail:'Zebra loaches eat snails.',mystery_snail:'Zebra loaches eat snails.',assassin_snail:'Zebra loaches eat snails.',trumpet_snail:'Zebra loaches eat snails.',ramshorn_snail:'Zebra loaches eat snails.'}},
  polka_dot_loach:            {min_fish:4,  name:'Polka Dot Loach',            tmin:75,tmax:86,pmin:6.5,pmax:7.5,gmin:3,gmax:12,bioload:2,size_in:2.5,min_gal:20, level:'Beginner',     note:'Group of 4+. White body with round black spots. Curious and active. Good snail control.',
    incompat:{nerite_snail:'Polka dot loaches eat snails.',mystery_snail:'Polka dot loaches eat snails.',assassin_snail:'Polka dot loaches eat snails.',ramshorn_snail:'Polka dot loaches eat snails.'}},
  sun_loach:                  {min_fish:4,  name:'Sun Loach',                  tmin:77,tmax:86,pmin:6.0,pmax:7.5,gmin:3,gmax:12,bioload:1,size_in:2.0,min_gal:15, level:'Beginner',     note:'Group of 4+. Orange-red body with dark spots. Small and peaceful. Endemic to the Mekong basin. Warm water fish.'},
  // --- Killifish ---
  gardneri_killifish:         {name:'Gardneri Killifish',         tmin:72,tmax:79,pmin:6.0,pmax:7.5,gmin:4,gmax:15,bioload:1,size_in:2.5,min_gal:10, level:'Intermediate', hard_reason:'Males are aggressive with each other. Keep one male per tank unless large. Jumper — tight lid required.',note:'One male per tank. Males show vivid blue-green and orange. Tight lid required. Great in a planted tank.'},
  american_flagfish:          {name:'American Flagfish',          tmin:65,tmax:77,pmin:6.5,pmax:8.0,gmin:5,gmax:20,bioload:2,size_in:2.0,min_gal:10, level:'Intermediate', hard_reason:'Males can be aggressive during breeding. Cooler water needed. May nip long-finned fish.',note:'Attractive killifish that eats hair algae. Males show patriotic red and blue coloration. Cooler water needed.'},
  // --- Nano Catfish ---
  asian_stone_catfish:        {min_fish:3,  name:'Asian Stone Catfish',        tmin:64,tmax:75,pmin:5.5,pmax:7.5,gmin:2,gmax:15,bioload:1,size_in:1.0,min_gal:5,  level:'Intermediate', hard_reason:'Cool water needed — unsuitable for tropical setups above 77F. Very small and easily outcompeted at feeding time.',note:'Tiny (1 in) Indian stream catfish. Flattened body. Group of 3+. Grazes on biofilm and algae. Cool water essential.'},
  twig_catfish:               {name:'Twig Catfish',               tmin:73,tmax:79,pmin:6.0,pmax:7.5,gmin:2,gmax:12,bioload:2,size_in:5.0,min_gal:30, level:'Advanced',     hard_reason:'Very delicate — starves quickly without enough driftwood and algae growth. Sensitive to poor water quality. Easily injured by boisterous tank mates.',note:'Looks just like a twig. Feeds on algae and driftwood. Needs excellent water quality and established algae growth.'},
  // --- Rainbowfish (nano/small) ---
  threadfin_rainbow:          {min_fish:6,  name:'Threadfin Rainbowfish',      tmin:73,tmax:82,pmin:6.5,pmax:7.5,gmin:4,gmax:12,bioload:1,size_in:1.5,min_gal:10, level:'Intermediate', hard_reason:'Extremely delicate slow-swimming fish. Easily outcompeted for food by any faster tank mate. Best in a species or gentle nano planted setup.',note:'School of 6+. Males develop spectacular thread-like fin extensions. Calm planted tank only.',
    incompat:{tiger_barb:'Tiger barbs will destroy the delicate fins of threadfin rainbowfish.',betta:'Bettas may attack the flowing fins of threadfin rainbowfish.',serpae_tetra:'Serpae tetras will nip the delicate fins of threadfin rainbowfish.',black_skirt_tetra:'Black skirt tetras will nip the flowing fins of threadfin rainbowfish.'}},
  forktail_blue_eye:          {min_fish:6,  name:'Forktail Blue-eye',          tmin:72,tmax:79,pmin:7.0,pmax:8.0,gmin:8,gmax:18,bioload:1,size_in:1.5,min_gal:10, level:'Intermediate', hard_reason:'Needs harder more alkaline water than most nano fish — opposite to blackwater species. Sensitive to acidic conditions.',note:'School of 6+. Brilliant yellow fins with a blue eye. Surface dweller from Papua New Guinea. Unusual water requirements for a nano fish.'},
  // --- Lampeye ---
  norman_lampeye:             {min_fish:6,  name:'Normans Lampeye',            tmin:72,tmax:82,pmin:6.0,pmax:7.5,gmin:4,gmax:15,bioload:1,size_in:1.2,min_gal:10, level:'Beginner',     note:'School of 6+. Brilliant blue iridescent eye. Active surface swimmer. Peaceful and very easy to keep. Great nano community fish.'},
  // --- Hatchetfish ---
  marble_hatchetfish:         {min_fish:6,  name:'Marble Hatchetfish',         tmin:73,tmax:82,pmin:5.5,pmax:7.0,gmin:1,gmax:10,bioload:1,size_in:1.5,min_gal:10, level:'Intermediate', hard_reason:'Strict surface swimmer. Requires a tight-fitting lid — will jump. Sensitive to water quality. Needs soft acidic water.',note:'School of 6+. Deep keel-shaped body. Surface insectivore. Must have a tight lid.'},
  silver_hatchetfish:         {min_fish:6,  name:'Silver Hatchetfish',         tmin:73,tmax:82,pmin:5.5,pmax:7.0,gmin:1,gmax:10,bioload:1,size_in:2.0,min_gal:15, level:'Intermediate', hard_reason:'Jumper — tight lid is essential. Soft acidic water preferred. Skittish and easily stressed by fast-moving tank mates.',note:'School of 6+. Silver and black body. Leaps for insects at the surface. Tight lid is mandatory.'},
  // --- Hillstream ---
  reticulated_hillstream:     {min_fish:3,  name:'Reticulated Hillstream Loach', tmin:65,tmax:77,pmin:6.5,pmax:7.5,gmin:4,gmax:12,bioload:1,size_in:2.0,min_gal:20, level:'Intermediate', hard_reason:'Needs very high flow, oxygenation, and cooler water. Standard low-flow setups will cause it to decline.',note:'Group of 3+. Intricate orange and black reticulated pattern. Grazes on algae and biofilm. High flow essential.'},
  // --- Gourami (small) ---
  chocolate_gourami:          {min_fish:4,  name:'Chocolate Gourami',          tmin:77,tmax:86,pmin:4.0,pmax:6.0,gmin:1,gmax:4, bioload:1,size_in:2.5,min_gal:20, level:'Advanced',     hard_reason:'One of the most demanding freshwater fish. Requires blackwater conditions: very soft, very acidic, tannin-rich water. Prone to bacterial and parasitic infections in unsuitable water. Mouthbrooder.',note:'School of 4+. Stunning chocolate-brown body with cream stripes. Blackwater specialist. Mouthbrooder. Expert level only.'},
};
// assign livestock types (override per species, default Fish)
['cherry_shrimp','crystal_shrimp','amano_shrimp','ghost_shrimp','blue_velvet_shrimp','snowball_shrimp','bamboo_shrimp','blue_dream_shrimp','yellow_shrimp','orange_sakura_shrimp','green_jade_shrimp','black_rose_shrimp','bloody_mary_shrimp','orange_rili_shrimp','red_rili_shrimp','blue_rili_shrimp','chocolate_shrimp','blue_bolt_shrimp','black_king_kong_shrimp','shadow_panda_shrimp','pinto_shrimp','super_tiger_shrimp','blue_tiger_shrimp','orange_tiger_shrimp','red_fancy_tiger_shrimp','vampire_shrimp','whisker_shrimp','babaulti_shrimp','malawa_shrimp','sulawesi_cardinal_shrimp'].forEach(function(k){ if(SP[k]) SP[k].type='Shrimp'; });
['nerite_snail','mystery_snail','assassin_snail','trumpet_snail','ramshorn_snail','zebra_nerite','horned_nerite','red_racer_nerite','rabbit_snail','black_devil_snail','pagoda_snail','spike_apple_snail','giant_apple_snail','trapdoor_snail','bladder_snail','pond_snail','ivory_mystery','gold_mystery','chocolate_rabbit_snail','winged_nerite'].forEach(function(k){ if(SP[k]) SP[k].type='Snail'; });
['cpo_crayfish','electric_blue_crayfish','marbled_crayfish','red_swamp_crayfish','white_specter_crayfish','brazos_dwarf_crayfish','cajun_dwarf_crayfish','red_claw_crayfish'].forEach(function(k){ if(SP[k]) SP[k].type='Crayfish'; });
['african_dwarf_frog'].forEach(function(k){ if(SP[k]) SP[k].type='Amphibian'; });
['red_eared_slider','indian_flapshell','painted_turtle'].forEach(function(k){ if(SP[k]) SP[k].type='Turtle'; });
Object.keys(SP).forEach(function(k){ if(!SP[k].type) SP[k].type='Fish'; });

// Swimming zone assignments — 'surface', 'mid', 'bottom', 'all'; default 'mid'
var _z_surface = ['clown_killifish','sparkling_gourami','striped_panchax','medaka','blue_medaka','white_medaka','koi_medaka','indian_flying_barb','halfbeak','wrestling_halfbeak','gambusia'];
var _z_bottom  = ['corydoras','panda_corydoras','peppered_corydoras','sterbai_corydoras','kuhli_loach','bristlenose_pleco','common_pleco','otocinclus','hillstream_loach','ram_cichlid','electric_blue_ram','bolivian_ram','siamese_algae_eater','flying_fox','red_tail_shark','garra','solar_catfish','striped_dwarf_catfish','tengara_catfish','scarlet_badis','badis','gangetic_leaffish','cherry_shrimp','crystal_shrimp','amano_shrimp','ghost_shrimp','blue_velvet_shrimp','snowball_shrimp','bamboo_shrimp','cpo_crayfish','electric_blue_crayfish','marbled_crayfish','red_swamp_crayfish','white_specter_crayfish','brazos_dwarf_crayfish','cajun_dwarf_crayfish','red_claw_crayfish','nerite_snail','mystery_snail','assassin_snail','trumpet_snail','ramshorn_snail','zebra_nerite','horned_nerite','red_racer_nerite','rabbit_snail','black_devil_snail','pagoda_snail','spike_apple_snail','giant_apple_snail','trapdoor_snail','bladder_snail','pond_snail','ivory_mystery','gold_mystery','chocolate_rabbit_snail','winged_nerite','blue_dream_shrimp','yellow_shrimp','orange_sakura_shrimp','green_jade_shrimp','black_rose_shrimp','bloody_mary_shrimp','orange_rili_shrimp','red_rili_shrimp','blue_rili_shrimp','chocolate_shrimp','blue_bolt_shrimp','black_king_kong_shrimp','shadow_panda_shrimp','pinto_shrimp','super_tiger_shrimp','blue_tiger_shrimp','orange_tiger_shrimp','red_fancy_tiger_shrimp','vampire_shrimp','whisker_shrimp','babaulti_shrimp','malawa_shrimp','sulawesi_cardinal_shrimp','rubber_lip_pleco','clown_pleco','albino_bristlenose_pleco','longfin_bristlenose_pleco','parotocinclus','pitbull_pleco','whiptail_catfish','twig_catfish','snowball_pleco','zebra_pleco','tiger_pleco','gold_nugget_pleco','blue_phantom_pleco','green_phantom_pleco','blue_eyed_pleco','chocolate_pleco','spotted_pleco','sailfin_pleco','royal_pleco','sewellia_loach','gastromyzon_loach','reticulated_hillstream_loach','reticulated_hillstream','chinese_algae_eater','rosy_loach'];
var _z_all     = ['goldfish','african_dwarf_frog','red_eared_slider','indian_flapshell','painted_turtle'];
_z_surface.forEach(function(k){ if(SP[k]) SP[k].zone='surface'; });
_z_bottom.forEach(function(k){  if(SP[k]) SP[k].zone='bottom'; });
_z_all.forEach(function(k){     if(SP[k]) SP[k].zone='all'; });
Object.keys(SP).forEach(function(k){ if(!SP[k].zone) SP[k].zone='mid'; });

// Activity level — 'low', 'medium', 'high'; default 'medium'
var _act_high = ['zebra_danio','giant_danio','tiger_barb','hillstream_loach','roseline_shark','boesemani_rainbow','malabar_danio','bengal_danio','indian_flying_barb','neon_rainbowfish','white_cloud_minnow','swordtail','african_cichlid','rosy_barb','chinese_algae_eater','florida_flagfish','gambusia','halfbeak','wrestling_halfbeak'];
var _act_low  = ['discus','kuhli_loach','badis','scarlet_badis','gangetic_leaffish','banded_leaffish','african_dwarf_frog','red_eared_slider','indian_flapshell','painted_turtle','goldfish','common_pleco','chili_rasbora','ember_tetra','celestial_pearl_danio','dwarf_puffer','sparkling_gourami','clown_killifish','honey_gourami','betta','otocinclus','ram_cichlid','electric_blue_ram','bolivian_ram','angelfish','bamboo_shrimp','pygmy_corydoras','pearl_gourami','medaka','blue_medaka','white_medaka','koi_medaka','indian_glass_fish','vampire_shrimp','sulawesi_cardinal_shrimp','blue_bolt_shrimp','black_king_kong_shrimp','shadow_panda_shrimp','pinto_shrimp','rosy_loach','twig_catfish','blue_eyed_pleco','pike_livebearer'];
var _territorial = ['betta','oscar','convict_cichlid','firemouth_cichlid','african_cichlid','red_tail_shark','peacock_cichlid','paradise_fish','blue_gourami','dwarf_gourami','flying_fox','electric_blue_crayfish','red_swamp_crayfish','white_specter_crayfish','chinese_algae_eater','tiger_pleco','florida_flagfish','halfbeak','wrestling_halfbeak','gambusia','xenotoca_eiseni'];
_act_high.forEach(function(k){ if(SP[k]) SP[k].activity='high'; });
_act_low.forEach(function(k){  if(SP[k]) SP[k].activity='low'; });
_territorial.forEach(function(k){ if(SP[k]) SP[k].territorial=true; });
Object.keys(SP).forEach(function(k){ if(!SP[k].activity) SP[k].activity='medium'; });

// ===== SALTWATER SPECIES DATABASE =====
var SP_SALT = {
  // --- Clownfish ---
  ocellaris_clownfish:      {name:'Ocellaris Clownfish',      tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3.5,min_gal:20, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'The classic clownfish. Hardy and peaceful. Forms a bond with bubble tip anemones. Great first saltwater fish.'},
  percula_clownfish:         {name:'Percula Clownfish',         tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3,  min_gal:20, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'True percula. Slightly smaller and more orange than ocellaris. Pairs well with bubble tip anemone. Very popular reef fish.'},
  black_ocellaris_clownfish: {name:'Black Ocellaris Clownfish', tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3.5,min_gal:20, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Black and white color morph of the ocellaris. Same care requirements. Striking contrast in a reef tank.'},
  maroon_clownfish:          {name:'Maroon Clownfish',          tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:6,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Largest clownfish. Deep maroon with white stripes. Aggressive and territorial. Can host in various anemones. Keep one per tank.'},
  tomato_clownfish:          {name:'Tomato Clownfish',          tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:5,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Hardy and bold. Single white bar behind the eye. Good beginner fish. Can be aggressive as an adult.'},
  cinnamon_clownfish:        {name:'Cinnamon Clownfish',        tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:4,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Rusty red-brown coloration. Single white bar. Similar temperament to tomato clownfish. Hardy and adaptable.'},
  // --- Tangs ---
  blue_tang:                 {name:'Blue Tang',                 tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:4,size_in:12, min_gal:100,level:'Intermediate', reef_safe:true,  salt:true,type:'fish',  note:'Vibrant blue with yellow tail. Very popular but needs at least 100 gallons. Ich-prone during acclimation. Active swimmer.'},
  yellow_tang:               {name:'Yellow Tang',               tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:3,size_in:8,  min_gal:75, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Bright yellow. One of the most popular saltwater fish. Hardy and active. Grazes on algae. Keep one per tank.'},
  sailfin_tang:              {name:'Sailfin Tang',              tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:4,size_in:15, min_gal:125,level:'Intermediate', reef_safe:true,  salt:true,type:'fish',  note:'Dramatic tall dorsal fin. Grows large. Needs a very long tank for swimming. Grazes heavily on algae.'},
  purple_tang:               {name:'Purple Tang',               tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:3,size_in:10, min_gal:100,level:'Intermediate', reef_safe:true,  salt:true,type:'fish',  note:'Deep purple body with yellow tail and fins. Aggressive toward other tangs. Keep one tang per tank unless very large setup.'},
  tomini_tang:               {name:'Tomini Tang',               tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:3,size_in:6,  min_gal:70, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Smaller tang with orange-tipped dorsal fin. Less aggressive than other tangs. Good algae grazer for medium tanks.'},
  kole_tang:                 {name:'Kole Tang',                 tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:3,size_in:7,  min_gal:70, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Brown with yellow spots. Excellent algae and film algae grazer. Less territorial than many tangs. Good for mid-size tanks.'},
  convict_tang:              {name:'Convict Tang',              tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:3,size_in:8,  min_gal:100,level:'Intermediate', reef_safe:true,  salt:true,type:'fish',  note:'White with black vertical stripes. Schools naturally. Active swimmer. Needs a long tank. Good algae grazer.'},
  achilles_tang:             {name:'Achilles Tang',             tmin:75,tmax:80,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:4,size_in:10, min_gal:100,level:'Advanced',     reef_safe:true,  salt:true,type:'fish',  note:'Stunning black body with orange teardrop spot. Demands pristine water and very high flow. Ich-prone. Expert fish.'},
  powder_blue_tang:          {name:'Powder Blue Tang',          tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:4,size_in:9,  min_gal:100,level:'Intermediate', reef_safe:true,  salt:true,type:'fish',  note:'Powder blue body with yellow dorsal. Very susceptible to ich. Needs excellent water quality and high flow. Quarantine recommended.'},
  powder_brown_tang:         {name:'Powder Brown Tang',         tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:4,size_in:9,  min_gal:100,level:'Intermediate', reef_safe:true,  salt:true,type:'fish',  note:'Brown body with white cheek patch and blue highlights. Similar care to powder blue. Needs quality water and swim room.'},
  naso_tang:                 {name:'Naso Tang',                 tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:5,size_in:18, min_gal:150,level:'Intermediate', reef_safe:true,  salt:true,type:'fish',  note:'Large and fast swimmer. Horn develops with age. Grazes macroalgae. Needs a very large tank. Generally peaceful toward other fish.'},
  blonde_naso_tang:          {name:'Blonde Naso Tang',          tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:5,size_in:18, min_gal:150,level:'Intermediate', reef_safe:true,  salt:true,type:'fish',  note:'Color variant of the naso tang with blonde highlights. Same care requirements. Grows very large and needs a big tank.'},
  // --- Angelfish ---
  coral_beauty:              {name:'Coral Beauty Angelfish',    tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:4,  min_gal:70, level:'Intermediate', reef_safe:'with_caution',salt:true,type:'fish',  note:'Purple with orange flanks. May nip at LPS corals and clam mantles. Usually reef-safe with ample space. Hardy and colorful.'},
  flame_angelfish:           {name:'Flame Angelfish',           tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:4,  min_gal:70, level:'Intermediate', reef_safe:'with_caution',salt:true,type:'fish',  note:'Brilliant orange-red with black stripes and blue highlights. May nip at corals. Active swimmer. Very striking in a reef.'},
  lemon_peel_angelfish:      {name:'Lemon Peel Angelfish',      tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:5,  min_gal:70, level:'Intermediate', reef_safe:'with_caution',salt:true,type:'fish',  note:'Bright yellow with blue eye ring. Known coral nipper. Best in FOWLR. Can work in reef with well-fed specimens and plenty of LPS.'},
  cherub_pygmy_angelfish:    {name:'Cherub Pygmy Angelfish',    tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Tiny deep blue angel with orange face. Smallest of the pygmy angels. Generally reef-safe. Good for smaller tanks.'},
  bicolor_angelfish:         {name:'Bicolor Angelfish',         tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:5,  min_gal:70, level:'Intermediate', reef_safe:'with_caution',salt:true,type:'fish',  note:'Front half yellow, rear half blue-purple. Can be finicky eater. May nip at corals. Needs hiding spots and varied diet.'},
  emperor_angelfish:         {name:'Emperor Angelfish',         tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:4,size_in:15, min_gal:180,level:'Advanced',     reef_safe:false, salt:true,type:'fish',  note:'Spectacular adult coloration. Juveniles look entirely different. FOWLR only — will eat corals and invertebrates. Needs a very large tank.'},
  koran_angelfish:           {name:'Koran Angelfish',           tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:4,size_in:15, min_gal:180,level:'Advanced',     reef_safe:false, salt:true,type:'fish',  note:'Large and striking. FOWLR only. Eats corals and invertebrates. Beautiful adult coloration with intricate patterns. Expert fish.'},
  french_angelfish:          {name:'French Angelfish',          tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:4,size_in:15, min_gal:180,level:'Advanced',     reef_safe:false, salt:true,type:'fish',  note:'Dark body with yellow-edged scales. Grows to 15 inches. FOWLR only. Eats sponges, corals and invertebrates in the wild.'},
  // --- Gobies ---
  firefish_goby:             {name:'Firefish Goby',             tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3,  min_gal:20, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'White body with striking red-orange tail. Peaceful and shy. Prone to jumping — needs a lid. Hides in rock crevices.'},
  purple_firefish_goby:      {name:'Purple Firefish Goby',      tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3,  min_gal:20, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'White with purple-to-red posterior. Stunning and peaceful. Jumper. Best kept in pairs or species tanks for best behavior.'},
  yellow_watchman_goby:      {name:'Yellow Watchman Goby',      tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:4,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Yellow with blue spots. Forms a symbiotic burrow partnership with pistol shrimp. Fun behavior to observe. Bottom dweller.'},
  tiger_watchman_goby:       {name:'Tiger Watchman Goby',       tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:5,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Gray and orange mottled pattern. Partners with pistol shrimp. Active sand sifter. Needs a sand bed.'},
  clown_goby:                {name:'Clown Goby',                tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:1.5,min_gal:10, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Tiny and colorful. Various color morphs. Often perches on SPS corals. Very small so may be eaten by large fish. Good nano tank fish.'},
  neon_goby:                 {name:'Neon Goby',                 tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:2,  min_gal:10, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Electric blue stripe. Natural cleaner fish — removes parasites from larger fish. Very peaceful. Great for nano reefs.'},
  citron_goby:               {name:'Citron Goby',               tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:2.5,min_gal:20, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Yellow-green with orange markings. Peaceful and undemanding. Perches on rocks and corals. Good in a reef tank.'},
  wheeler_goby:              {name:'Wheeler Goby',              tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Partners with pistol shrimp. Gray with orange and blue markings. Peaceful sand-sifting goby. Needs a sand substrate.'},
  yasha_haze_goby:           {name:'Yasha Haze Goby',           tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:2.5,min_gal:20, level:'Intermediate', reef_safe:true,  salt:true,type:'fish',  note:'White with orange spots and elaborate fin filaments. Pairs with pistol shrimp. Shy and can jump. Lid required.'},
  black_ray_shrimp_goby:     {name:'Black Ray Shrimp Goby',     tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:4,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'White with striking black dots. Shares burrow with pistol shrimp. Very peaceful. Sand substrate required.'},
  dracula_goby:              {name:'Dracula Goby',              tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3,  min_gal:20, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Red-orange with spotted pattern. Pairs with pistol shrimp. Active and peaceful. Nice pop of color in a reef tank.'},
  rainfordi_goby:            {name:'Rainfordi Goby',            tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:2.5,min_gal:30, level:'Intermediate', reef_safe:true,  salt:true,type:'fish',  note:'Green with orange stripes. Grazes microalgae from sand. Needs a healthy sand bed with microorganisms. Can starve in bare-bottom tanks.'},
  // --- Wrasses ---
  six_line_wrasse:           {name:'Six Line Wrasse',           tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:3,  min_gal:30, level:'Beginner',     reef_safe:'with_caution',salt:true,type:'fish',  note:'Purple and orange with 6 blue lines. Active and bold. Can harass small peaceful fish as it matures. Great at hunting flatworms.'},
  yellow_coris_wrasse:       {name:'Yellow Coris Wrasse',       tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:5,  min_gal:50, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Bright yellow. Reef-safe and hunts bristle worms and pyramidellid snails. Buries in sand to sleep. Needs a sandbed.'},
  melanurus_wrasse:          {name:'Melanurus Wrasse',          tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:5,  min_gal:50, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Multicolored with green, orange and blue. Excellent flatworm and fireworm eater. Buries in sand. Reef-safe with most inverts.'},
  carpenter_wrasse:          {name:'Carpenter Wrasse',          tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:5,  min_gal:50, level:'Intermediate', reef_safe:true,  salt:true,type:'fish',  note:'Pink with brilliant blue-green scale highlights. Active and peaceful. Reef-safe. May eat small ornamental shrimp.'},
  dragon_wrasse:             {name:'Dragon Wrasse',             tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:12, min_gal:100,level:'Advanced',     reef_safe:'with_caution',salt:true,type:'fish',  note:'Dramatic juvenile with long flowing fins. Adults are entirely different. Grows large and becomes aggressive. FOWLR preferred.'},
  leopard_wrasse:            {name:'Leopard Wrasse',            tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:5,  min_gal:50, level:'Advanced',     reef_safe:true,  salt:true,type:'fish',  note:'Intricate spotted pattern. Can be difficult to acclimate. Picky eater initially. Buries in sand. Needs a deep sand bed.'},
  mystery_wrasse:            {name:'Mystery Wrasse',            tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:4,  min_gal:50, level:'Intermediate', reef_safe:true,  salt:true,type:'fish',  note:'Purple with yellow lines. Semi-aggressive. Can coexist in reef but may nip at other small fish. Secure lid recommended.'},
  fairy_wrasse:              {name:'Fairy Wrasse',              tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Various vibrant colors depending on species. Peaceful and reef-safe. Males display intensely. Active swimmer near rockwork.'},
  canary_wrasse:             {name:'Canary Wrasse',             tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:5,  min_gal:50, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'All-yellow wrasse. Peaceful and active. Eats small crustaceans and worms. May eat ornamental shrimp. Good reef addition otherwise.'},
  lubbock_wrasse:            {name:'Lubbock Wrasse',            tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:3,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Purple and orange. Very peaceful and colorful. Good reef fish. Active but non-aggressive toward tank mates.'},
  // --- Blennies ---
  tailspot_blenny:           {name:'Tailspot Blenny',           tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:2,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Small blenny with black spot at tail base. Grazes algae. Perches on rocks. Peaceful and undemanding. Great nano reef fish.'},
  lawnmower_blenny:          {name:'Lawnmower Blenny',          tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:5,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Excellent algae grazer. Mows down film and hair algae. Comical appearance. May nip at LPS if starved of algae. Provide supplemental feeding.'},
  bicolor_blenny:            {name:'Bicolor Blenny',            tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:4,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Front blue, rear orange. Bright and active. Good algae grazer. Perches in rock holes. Very peaceful reef inhabitant.'},
  midas_blenny:              {name:'Midas Blenny',              tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:5,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Golden yellow. Spends time in midwater unlike most blennies. Mimics anthias swimming style. Peaceful and colorful.'},
  sailfin_blenny:            {name:'Sailfin Blenny',            tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:5,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Dramatic tall dorsal and anal fins. Perches on rockwork. Active and interesting behavior. Grazes algae.'},
  algae_blenny:              {name:'Algae Blenny',              tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:4,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Brown and mottled to blend with rockwork. Voracious algae grazer. Useful cleanup crew member. Very hardy.'},
  black_combtooth_blenny:    {name:'Black Combtooth Blenny',    tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:4,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Dark mottled coloration. Blends into rockwork. Grazes algae. Active and bold for a blenny.'},
  striped_blenny:            {name:'Striped Blenny',            tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3.5,min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Dark horizontal stripes. Curious and active. Good algae grazer. Hardy and undemanding.'},
  // --- Cardinalfish ---
  bangaii_cardinalfish:      {name:'Bangaii Cardinalfish',      tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3,  min_gal:20, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Dramatic black and white striped pattern. Can be a slow eater. Keep with non-aggressive fish. Pairs breed readily in captivity.'},
  pajama_cardinalfish:       {name:'Pajama Cardinalfish',       tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3,  min_gal:20, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Polka-dotted rear half, orange front. Peaceful and slow-moving. Groups of 3+ look spectacular. Easy care.'},
  threadfin_cardinalfish:    {name:'Threadfin Cardinalfish',    tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:2.5,min_gal:20, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Elongated fin rays. Very peaceful. Best kept in groups. Hides in coral branches during the day.'},
  spotted_cardinalfish:      {name:'Spotted Cardinalfish',      tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:2.5,min_gal:20, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Red with white spots. Very peaceful. Active at dusk. Great reef fish that harms nothing.'},
  // --- Chromis / Damsels ---
  green_chromis:             {name:'Green Chromis',             tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:3,  min_gal:50, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Electric green-blue. Schools in the upper water column. Keep in groups of 5+. Very active and peaceful. Great schooling fish.'},
  blue_reef_chromis:         {name:'Blue/Green Chromis',        tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:3,  min_gal:50, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Blue-green iridescent. Active schooling fish. Peaceful. Groups of 5+ are ideal. Adds movement to the upper tank.'},
  domino_damsel:             {name:'Domino Damsel',             tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:5,  min_gal:50, level:'Beginner',     reef_safe:'with_caution',salt:true,type:'fish',  note:'Black with white spots as juvenile — spots fade with age. Juveniles are cute but adults become very aggressive. Use with caution.'},
  blue_damsel:               {name:'Blue Damsel',               tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:3,  min_gal:30, level:'Beginner',     reef_safe:'with_caution',salt:true,type:'fish',  note:'Electric blue. Very hardy. Often used for cycling but can become a bully. Remove before adding more peaceful fish.'},
  yellowtail_damsel:         {name:'Yellowtail Damsel',         tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:3,  min_gal:30, level:'Beginner',     reef_safe:'with_caution',salt:true,type:'fish',  note:'Blue body with yellow tail. Less aggressive than many damsels. Hardy and colorful but can still be territorial.'},
  threestripe_damsel:        {name:'Three-Stripe Damsel',       tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:3.5,min_gal:50, level:'Beginner',     reef_safe:'with_caution',salt:true,type:'fish',  note:'White with black vertical bars. Very aggressive and territorial despite small size. Can prevent other fish from eating.'},
  azure_damsel:              {name:'Azure Damsel',              tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:3,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Blue and yellow two-tone. One of the more peaceful damsels. Reef-safe. Good beginner fish.'},
  talbot_damsel:             {name:'Talbot Damsel',             tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:3,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Purple-pink coloration. Relatively peaceful for a damsel. Good in groups or with other non-aggressive fish.'},
  // --- Dottybacks ---
  neon_dottyback:            {name:'Neon Dottyback',            tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3,  min_gal:20, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Purple/orange bicolor. Hardy and bold. Can be aggressive toward similar-looking fish. Territorial around its cave.'},
  orchid_dottyback:          {name:'Orchid Dottyback',          tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3,  min_gal:20, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Solid purple. Hardy and reef-safe. Can harass small peaceful fish. Add last or use distraction techniques.'},
  strawberry_dottyback:      {name:'Strawberry Dottyback',      tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3,  min_gal:20, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Solid magenta-pink. Very vibrant. Territorial but generally manageable. Add to tank before peaceful fish for best results.'},
  splendid_dottyback:        {name:'Splendid Dottyback',        tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3,  min_gal:20, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Electric blue with yellow tail. Reef-safe. Territorial — keep one per tank. Very colorful and active.'},
  // --- Hawkfish ---
  flame_hawkfish:            {name:'Flame Hawkfish',            tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:4,  min_gal:30, level:'Beginner',     reef_safe:'with_caution',salt:true,type:'fish',  eats_inv:true, note:'Brilliant red with black saddle. Perches on rocks and coral. Will eat small shrimp and ornamental crustaceans. Avoid with cleaner shrimp.', incompat:{scarlet_cleaner_shrimp:'Flame Hawkfish eats cleaner shrimp.',blood_shrimp:'Flame Hawkfish eats ornamental shrimp.',peppermint_shrimp:'Flame Hawkfish eats small shrimp.',pistol_shrimp:'Flame Hawkfish eats small shrimp.',sexy_shrimp:'Flame Hawkfish eats small shrimp.',banded_coral_shrimp:'Flame Hawkfish eats ornamental shrimp.',camelback_shrimp:'Flame Hawkfish eats small shrimp.'}},
  longnose_hawkfish:         {name:'Longnose Hawkfish',         tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:5,  min_gal:30, level:'Intermediate', reef_safe:'with_caution',salt:true,type:'fish',  eats_inv:true, note:'Red and white checked pattern with elongated snout. Perches in gorgonians and sea fans. Will eat small shrimp.'},
  arc_eye_hawkfish:          {name:'Arc-Eye Hawkfish',          tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:5,  min_gal:50, level:'Intermediate', reef_safe:'with_caution',salt:true,type:'fish',  eats_inv:true, note:'Brown with distinctive arc-eye pattern. Ambush predator. Will eat small shrimp and crabs. Interesting perching behavior.'},
  // --- Triggers ---
  clown_triggerfish:         {name:'Clown Triggerfish',         tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:5,size_in:20, min_gal:300,level:'Advanced',     reef_safe:false, salt:true,type:'fish',  eats_inv:true, eats_fish:true, note:'Dramatic but destructive. Eats all invertebrates and may attack other fish and even its owner. FOWLR with large robust fish only.'},
  niger_triggerfish:         {name:'Niger Triggerfish',         tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:4,size_in:12, min_gal:150,level:'Intermediate', reef_safe:'with_caution',salt:true,type:'fish',  eats_inv:true, note:'Purple-blue with red-orange teeth. Less aggressive than other triggers. May eat inverts but sometimes reef-safe. Unpredictable.'},
  bluechin_triggerfish:      {name:'Bluechin Triggerfish',      tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:3,size_in:9,  min_gal:100,level:'Intermediate', reef_safe:'with_caution',salt:true,type:'fish',  note:'Blue chin patch on males. One of the more peaceful triggers. May still eat inverts. Needs a large tank.'},
  crosshatch_triggerfish:    {name:'Crosshatch Triggerfish',    tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:3,size_in:12, min_gal:150,level:'Advanced',     reef_safe:'with_caution',salt:true,type:'fish',  note:'Spectacular grid pattern on flanks. One of the most beautiful triggers. Relatively peaceful. May nibble inverts occasionally.'},
  // --- Puffers ---
  porcupine_puffer:          {name:'Porcupine Puffer',          tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:5,size_in:12, min_gal:100,level:'Intermediate', reef_safe:false, salt:true,type:'fish',  eats_inv:true, note:'Spiny and charismatic. Inflates when threatened. Eats all invertebrates and corals. FOWLR only. Very interactive with owners.'},
  dogface_puffer:            {name:'Dogface Puffer',            tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:5,size_in:13, min_gal:100,level:'Intermediate', reef_safe:false, salt:true,type:'fish',  eats_inv:true, note:'Large eyes and dog-like face. Very personable. Eats all invertebrates and corals. FOWLR only. Very interactive and friendly.'},
  valentini_puffer:          {name:'Valentini Puffer',          tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:4,  min_gal:50, level:'Intermediate', reef_safe:'with_caution',salt:true,type:'fish',  eats_inv:true, note:'Small and strikingly patterned. May nip at corals and inverts. Some are kept in reefs with minimal damage but results vary.'},
  // --- Butterflyfish ---
  copper_banded_butterfly:   {name:'Copperband Butterflyfish',  tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:8,  min_gal:70, level:'Advanced',     reef_safe:'with_caution',salt:true,type:'fish',  note:'Copper bands and long snout. Can eat aiptasia (pest anemones). Often refuses prepared food. Expert fish. May nip at small polyp corals.'},
  raccoon_butterfly:         {name:'Raccoon Butterflyfish',     tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:3,size_in:8,  min_gal:100,level:'Intermediate', reef_safe:false, salt:true,type:'fish',  note:'Black mask and yellow-orange body. FOWLR only — eats corals and invertebrates. Good for a large FOWLR community.'},
  longnose_butterfly:        {name:'Longnose Butterflyfish',    tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:9,  min_gal:70, level:'Intermediate', reef_safe:'with_caution',salt:true,type:'fish',  note:'Long pointy snout to pick at rock crevices. Sometimes kept in reefs. May eat small polyps and tube worms. FOWLR preferred.'},
  threadfin_butterfly:       {name:'Threadfin Butterflyfish',   tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:9,  min_gal:100,level:'Advanced',     reef_safe:false, salt:true,type:'fish',  note:'Spectacular fin extensions. FOWLR only. Eats corals. Sensitive fish that requires expert care and excellent water quality.'},
  pearlscale_butterfly:      {name:'Pearlscale Butterflyfish',  tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:3,size_in:6,  min_gal:70, level:'Intermediate', reef_safe:false, salt:true,type:'fish',  note:'Pearl-pattern scaling. FOWLR only — eats corals and tube worms. Hardy once established.'},
  // --- Dragonets ---
  mandarin_dragonet:         {name:'Mandarin Dragonet',         tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3,  min_gal:30, level:'Advanced',     reef_safe:true,  salt:true,type:'fish',  note:'Psychedelic blue-green pattern. Almost exclusively eats live copepods. Needs a mature tank with a healthy copepod population. Very delicate.'},
  spotted_dragonet:          {name:'Spotted Dragonet',          tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3,  min_gal:30, level:'Advanced',     reef_safe:true,  salt:true,type:'fish',  note:'Spotted variant dragonet. Requires live copepods. Very similar to mandarin in care. Expert care needed.'},
  // --- Rabbitfish ---
  foxface_rabbitfish:        {name:'Foxface Rabbitfish',        tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:4,size_in:10, min_gal:100,level:'Intermediate', reef_safe:'with_caution',salt:true,type:'fish',  note:'Yellow with striking black and white face. Venomous spines — handle with care. Grazes algae. May nip at soft corals if hungry.'},
  magnificent_foxface:       {name:'Magnificent Foxface',       tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:4,size_in:9,  min_gal:100,level:'Intermediate', reef_safe:'with_caution',salt:true,type:'fish',  note:'Similar to foxface with more elaborate markings. Venomous spines. Good algae grazer. FOWLR is safer to avoid coral nipping.'},
  // --- Others ---
  seahorse:                  {name:'Seahorse',                  tmin:70,tmax:76,pmin:8.1,pmax:8.3,gmin:33,gmax:35,bioload:1,size_in:6,  min_gal:30, level:'Advanced',     reef_safe:true,  salt:true,type:'fish',  note:'Requires a calm species tank. Cannot compete with active fish for food. Needs live or frozen mysis shrimp twice daily. Pairs bond for life.'},
  pipefish:                  {name:'Pipefish',                  tmin:70,tmax:76,pmin:8.1,pmax:8.3,gmin:33,gmax:35,bioload:1,size_in:7,  min_gal:30, level:'Advanced',     reef_safe:true,  salt:true,type:'fish',  note:'Long and slender relative of seahorse. Same care needs. Needs live food or frozen mysis. Keep with other slow, peaceful tank mates only.'},
  flamefish:                 {name:'Flamefish',                 tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3,  min_gal:20, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Bright red with long tail filaments. Very peaceful. Best kept in pairs or small groups. Great for small reef tanks.'},
  royal_dottyback:           {name:'Royal Dottyback',           tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3,  min_gal:20, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Purple and yellow bicolor. Similar to orchid dottyback. Territorial. Add before smaller peaceful species.'},
  chalk_bass:                {name:'Chalk Bass',                tmin:70,tmax:80,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:3,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Purple and orange bands. Hardy and adaptable. Tolerates slightly cooler water. Can be kept in small groups.'},
  blackcap_basslet:          {name:'Blackcap Basslet',          tmin:72,tmax:80,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:3.5,min_gal:30, level:'Intermediate', reef_safe:true,  salt:true,type:'fish',  note:'Purple body with black cap. From deep water. Needs cooler temps and may be shy. Can coexist in a reef tank.'},
  assessor_basslet:          {name:'Assessor Basslet',          tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:2.5,min_gal:20, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Blue or yellow forms. Swims upside down near cave ceilings. Very peaceful and reef-safe. Fascinating behavior.'},
  swissguard_basslet:        {name:'Swiss Guard Basslet',       tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:2.5,min_gal:20, level:'Beginner',     reef_safe:true,  salt:true,type:'fish',  note:'Red and yellow striped. Very small and peaceful. Great for nano reefs. Swims near rockwork.'},
  helfrichi_firefish:        {name:'Helfrich Firefish',         tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3,  min_gal:20, level:'Intermediate', reef_safe:true,  salt:true,type:'fish',  note:'Purple and yellow. Rarer and more valuable than common firefish. Same care — shy, jumper, needs a lid. Stunning fish.'},
  // ===== CORALS =====
  // --- LPS ---
  torch_coral:               {name:'Torch Coral',               tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:0,size_in:6,  min_gal:30, level:'Beginner',     reef_safe:'with_caution',salt:true,type:'coral', note:'Long flowing polyps. Needs medium flow — not too strong. Sweeper tentacles can sting neighboring corals. Space 6+ inches from others.'},
  hammer_coral:              {name:'Hammer Coral',              tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:0,size_in:6,  min_gal:30, level:'Beginner',     reef_safe:'with_caution',salt:true,type:'coral', note:'Hammer-shaped tips. Sweeper tentacles at night sting neighbors. Place with ample space. Very popular LPS. Medium light and flow.'},
  frogspawn_coral:           {name:'Frogspawn Coral',           tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:0,size_in:6,  min_gal:30, level:'Beginner',     reef_safe:'with_caution',salt:true,type:'coral', note:'Branching form of Euphyllia. Similar care to hammer. Sweeper tentacles at night. Can sting Torch and Hammer — keep apart.'},
  hammer_wall_coral:         {name:'Hammer Wall Coral',         tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:0,size_in:8,  min_gal:50, level:'Beginner',     reef_safe:'with_caution',salt:true,type:'coral', note:'Wall (non-branching) form of hammer coral. Same sweeper tentacle care. Grows wide rather than tall. Statement piece in a reef.'},
  bubble_coral:              {name:'Bubble Coral',              tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:0,size_in:5,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'coral', note:'Large water-filled bubbles during the day. Deflates at night. Low to medium flow — high flow damages bubbles. Easy care.'},
  open_brain_coral:          {name:'Open Brain Coral',          tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:0,size_in:8,  min_gal:50, level:'Beginner',     reef_safe:true,  salt:true,type:'coral', note:'Wavy, maze-like surface in many colors. Place on sand or rubble, not on hard rock. Target-feed with meaty foods. Very rewarding.'},
  lobophyllia_brain_coral:   {name:'Brain Coral (Lobophyllia)', tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:0,size_in:6,  min_gal:50, level:'Beginner',     reef_safe:true,  salt:true,type:'coral', note:'Hard plate coral with deep valleys. Low to medium light and flow. Hardy LPS. Benefits from target feeding meaty foods.'},
  elegance_coral:            {name:'Elegance Coral',            tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:0,size_in:8,  min_gal:50, level:'Intermediate', reef_safe:true,  salt:true,type:'coral', note:'Long flowing polyps like a torch. Place on sand or fine rubble. Sensitive to placement. Clownfish may host in it.'},
  candy_cane_coral:          {name:'Candy Cane Coral',          tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:0,size_in:4,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'coral', note:'Branching LPS with candy-cane green and white tips. Hardy and forgiving. Medium light and flow. Grows relatively quickly for an LPS.'},
  duncan_coral:              {name:'Duncan Coral',              tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:0,size_in:4,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'coral', note:'Branching coral with large puffy polyps. Easy beginner coral. Medium light and low flow. Responds well to target feeding.'},
  blastomussa:               {name:'Blastomussa',               tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:0,size_in:4,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'coral', note:'Large disc polyps in many colors. Very easy care. Low to medium light and low flow. Great beginner LPS.'},
  chalice_coral:             {name:'Chalice Coral',             tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:0,size_in:5,  min_gal:50, level:'Intermediate', reef_safe:true,  salt:true,type:'coral', note:'Plating LPS with intricate color patterns. Can sting nearby corals with sweepers. Low to medium light. Very collectable.'},
  micromussa:                {name:'Micromussa',                tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:0,size_in:3,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'coral', note:'Formerly classified as Acanthastrea lordhowensis. Very popular and colorful. Easy care. Low to medium light and flow.'},
  acan_coral:                {name:'Acan Coral',                tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:0,size_in:4,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'coral', note:'Colorful plating coral. Very easy care. Low to medium light and flow. Benefits from target feeding meaty foods. Fast grower.'},
  plate_coral:               {name:'Plate Coral',               tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:0,size_in:8,  min_gal:50, level:'Intermediate', reef_safe:true,  salt:true,type:'coral', note:'Free-living disc coral placed on sand. Needs to be righted if flipped. Feeds nocturnally. Can move short distances. Medium care.'},
  scroll_coral:              {name:'Scroll Coral (Turbinaria)',  tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:0,size_in:6,  min_gal:50, level:'Intermediate', reef_safe:true,  salt:true,type:'coral', note:'Plating scroll-shaped coral. Hardy. Low to medium light. Tolerant of varying water flow. Interesting architectural form.'},
  // --- SPS ---
  acropora:                  {name:'Acropora (SPS)',             tmin:76,tmax:82,pmin:8.2,pmax:8.4,gmin:34,gmax:36,bioload:0,size_in:12, min_gal:75, level:'Advanced',     reef_safe:true,  salt:true,type:'coral', note:'Branching SPS. Pristine water required — zero ammonia, nitrate < 5 ppm, strong flow, intense light. Stony coral for experienced reef keepers.'},
  montipora:                 {name:'Montipora (SPS)',            tmin:76,tmax:82,pmin:8.2,pmax:8.4,gmin:34,gmax:36,bioload:0,size_in:8,  min_gal:50, level:'Intermediate', reef_safe:true,  salt:true,type:'coral', note:'Plating or encrusting SPS. More forgiving than Acropora. Good beginner SPS. Needs strong light and moderate flow.'},
  stylophora:                {name:'Stylophora (SPS)',           tmin:76,tmax:82,pmin:8.2,pmax:8.4,gmin:34,gmax:36,bioload:0,size_in:6,  min_gal:50, level:'Intermediate', reef_safe:true,  salt:true,type:'coral', note:'Branching SPS with stubby branches. Fast grower. Good for beginners transitioning to SPS. High light and flow needed.'},
  pocillopora:               {name:'Pocillopora (SPS)',          tmin:76,tmax:82,pmin:8.2,pmax:8.4,gmin:34,gmax:36,bioload:0,size_in:6,  min_gal:50, level:'Intermediate', reef_safe:true,  salt:true,type:'coral', note:'Branching SPS. Hardy starter SPS coral. Can host small gobies. High light and moderate-high flow.'},
  seriatopora:               {name:'Seriatopora (SPS)',          tmin:76,tmax:82,pmin:8.2,pmax:8.4,gmin:34,gmax:36,bioload:0,size_in:5,  min_gal:50, level:'Advanced',     reef_safe:true,  salt:true,type:'coral', note:'Bird nest coral with thin branching. Fast grower but sensitive to parameter swings. Needs high flow and strong light.'},
  porites:                   {name:'Porites (SPS)',              tmin:76,tmax:82,pmin:8.2,pmax:8.4,gmin:34,gmax:36,bioload:0,size_in:6,  min_gal:50, level:'Intermediate', reef_safe:true,  salt:true,type:'coral', note:'Massive or branching SPS. Very hardy and tolerant of moderate conditions. Grows slowly. Good transitional SPS coral.'},
  pavona:                    {name:'Pavona (SPS)',               tmin:76,tmax:82,pmin:8.2,pmax:8.4,gmin:34,gmax:36,bioload:0,size_in:6,  min_gal:50, level:'Intermediate', reef_safe:true,  salt:true,type:'coral', note:'Plating or branching SPS. Unusual star-shaped corallites. Hardy intermediate SPS. Moderate light and flow.'},
  anacropora:                {name:'Anacropora (SPS)',           tmin:76,tmax:82,pmin:8.2,pmax:8.4,gmin:34,gmax:36,bioload:0,size_in:6,  min_gal:50, level:'Advanced',     reef_safe:true,  salt:true,type:'coral', note:'Thin branching SPS similar to Acropora. Fast growing with minimal polyp extension. Expert level care. Needs pristine conditions.'},
  psammocora:                {name:'Psammocora (SPS)',           tmin:76,tmax:82,pmin:8.2,pmax:8.4,gmin:34,gmax:36,bioload:0,size_in:5,  min_gal:50, level:'Intermediate', reef_safe:true,  salt:true,type:'coral', note:'Encrusting to plating SPS. More tolerant than other SPS. Good transition coral. Moderate light and flow.'},
  // --- Soft Corals ---
  mushroom_coral:            {name:'Mushroom Coral',             tmin:75,tmax:82,pmin:8.0,pmax:8.4,gmin:32,gmax:36,bioload:0,size_in:3,  min_gal:10, level:'Beginner',     reef_safe:true,  salt:true,type:'coral', note:'Disc-shaped soft coral. Extremely hardy. Very low light and flow. Can spread quickly. Ideal first coral for new reef keepers.'},
  ricordea_mushroom:         {name:'Ricordea Mushroom',          tmin:75,tmax:82,pmin:8.0,pmax:8.4,gmin:32,gmax:36,bioload:0,size_in:3,  min_gal:10, level:'Beginner',     reef_safe:true,  salt:true,type:'coral', note:'Pimply-textured mushroom in vivid colors. Low to medium light and flow. Very popular and colorful. Easy beginner coral.'},
  yuma_mushroom:             {name:'Yuma Mushroom',              tmin:75,tmax:82,pmin:8.0,pmax:8.4,gmin:32,gmax:36,bioload:0,size_in:3,  min_gal:10, level:'Beginner',     reef_safe:true,  salt:true,type:'coral', note:'Textured mushroom with radial pattern. Similar to ricordea. Very easy care. Can command high prices for unusual colors.'},
  leather_coral:             {name:'Leather Coral',              tmin:75,tmax:82,pmin:8.0,pmax:8.4,gmin:32,gmax:36,bioload:0,size_in:8,  min_gal:50, level:'Beginner',     reef_safe:'with_caution',salt:true,type:'coral', note:'Large leathery soft coral. Releases chemicals that can inhibit SPS growth. Normal in tanks with good water flow and carbon. Easy care.'},
  devils_hand_coral:         {name:'Devils Hand Coral',          tmin:75,tmax:82,pmin:8.0,pmax:8.4,gmin:32,gmax:36,bioload:0,size_in:8,  min_gal:50, level:'Beginner',     reef_safe:true,  salt:true,type:'coral', note:'Lobed leather coral. Distinctive hand shape when open. Very hardy. Medium light and flow. Can grow large and sway in flow.'},
  star_polyps:               {name:'Green Star Polyps',          tmin:75,tmax:82,pmin:8.0,pmax:8.4,gmin:32,gmax:36,bioload:0,size_in:4,  min_gal:10, level:'Beginner',     reef_safe:true,  salt:true,type:'coral', note:'Brilliant neon green. Encrusts surfaces rapidly. Very fast grower — may overgrow neighboring corals. Easy care. Needs pruning.'},
  kenya_tree_coral:          {name:'Kenya Tree Coral',           tmin:75,tmax:82,pmin:8.0,pmax:8.4,gmin:32,gmax:36,bioload:0,size_in:6,  min_gal:20, level:'Beginner',     reef_safe:true,  salt:true,type:'coral', note:'Branching soft coral. Extremely hardy and fast growing. Drops branches to propagate. Good starter coral but can take over.'},
  cauliflower_soft_coral:    {name:'Cauliflower Soft Coral',     tmin:75,tmax:82,pmin:8.0,pmax:8.4,gmin:32,gmax:36,bioload:0,size_in:5,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'coral', note:'Branching soft coral with granular texture. Easy care. Medium flow. Gets brown without enough light. Fairly fast grower.'},
  clove_polyp:               {name:'Clove Polyp',                tmin:75,tmax:82,pmin:8.0,pmax:8.4,gmin:32,gmax:36,bioload:0,size_in:3,  min_gal:10, level:'Beginner',     reef_safe:true,  salt:true,type:'coral', note:'Tiny feathery polyps on a rubbery mat. Encrusts rock quickly. Easy care. Can spread aggressively. Very popular beginner coral.'},
  pulsing_xenia:             {name:'Pulsing Xenia',              tmin:75,tmax:82,pmin:8.0,pmax:8.4,gmin:32,gmax:36,bioload:0,size_in:4,  min_gal:10, level:'Beginner',     reef_safe:true,  salt:true,type:'coral', note:'Hypnotic pulsing motion. Very easy care. Fast spreader — may need pruning. Thrives in slightly elevated nutrients.'},
  colt_coral:                {name:'Colt Coral',                 tmin:75,tmax:82,pmin:8.0,pmax:8.4,gmin:32,gmax:36,bioload:0,size_in:6,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'coral', note:'Rubbery branching soft coral. Very hardy. Releases irritants when stressed — run carbon and ensure good flow. Easy beginner coral.'},
  zoanthids:                 {name:'Zoanthids',                  tmin:75,tmax:82,pmin:8.0,pmax:8.4,gmin:32,gmax:36,bioload:0,size_in:3,  min_gal:10, level:'Beginner',     reef_safe:true,  salt:true,type:'coral', note:'Colorful button polyps. Huge variety of colors. Caution: some contain palytoxin — do not handle with open wounds or allow to splash near eyes.'},
  palythoa:                  {name:'Palythoa',                   tmin:75,tmax:82,pmin:8.0,pmax:8.4,gmin:32,gmax:36,bioload:0,size_in:3,  min_gal:10, level:'Beginner',     reef_safe:true,  salt:true,type:'coral', note:'Large button polyps, cousins of zoanthids. Can contain palytoxin — same cautions apply. Very hardy and easy to grow.'},
  encrusting_gorgonian:      {name:'Encrusting Gorgonian',       tmin:75,tmax:82,pmin:8.0,pmax:8.4,gmin:32,gmax:36,bioload:0,size_in:4,  min_gal:30, level:'Intermediate', reef_safe:true,  salt:true,type:'coral', note:'Encrusts rock in purple-pink matrix. Photosynthetic. Moderate light and flow. Interesting texture. Less demanding than branching gorgonians.'},
  purple_plume_gorgonian:    {name:'Purple Plume Gorgonian',     tmin:75,tmax:82,pmin:8.0,pmax:8.4,gmin:32,gmax:36,bioload:0,size_in:8,  min_gal:50, level:'Advanced',     reef_safe:true,  salt:true,type:'coral', note:'Non-photosynthetic. Requires heavy target feeding with phytoplankton and copepods daily. Difficult care but visually spectacular.'},
  // --- Anemones ---
  bubble_tip_anemone:        {name:'Bubble Tip Anemone',         tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:0,size_in:12, min_gal:30, level:'Intermediate', reef_safe:'with_caution',salt:true,type:'coral', note:'Natural host for clownfish. Can sting and kill nearby corals if it wanders. Established tank required. Needs good light and feeding.'},
  long_tentacle_anemone:     {name:'Long Tentacle Anemone',      tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:0,size_in:14, min_gal:50, level:'Advanced',     reef_safe:'with_caution',salt:true,type:'coral', note:'Lives in sand substrate. Very long stinging tentacles. Can be hosted by clownfish. Difficult to keep — needs established tank.'},
  carpet_anemone:            {name:'Carpet Anemone',             tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:0,size_in:24, min_gal:100,level:'Advanced',     reef_safe:false, salt:true,type:'coral', note:'Extremely powerful sting. Will kill fish that swim into it. Giant and demanding. Expert keepers only. Not truly reef-safe.'},
  // --- Other ---
  sea_fan:                   {name:'Sea Fan',                    tmin:75,tmax:80,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:0,size_in:12, min_gal:70, level:'Advanced',     reef_safe:true,  salt:true,type:'coral', note:'Non-photosynthetic branching gorgonian. Needs daily target feeding with zooplankton and phytoplankton. High water flow required.'},
  trumpet_coral:             {name:'Trumpet Coral (Caulastrea)', tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:0,size_in:4,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'coral', note:'Branching LPS with round polyp openings. Very hardy. Low to medium light and flow. Good starter LPS. Benefits from feeding.'},
  // ===== INVERTEBRATES =====
  // --- Shrimp ---
  scarlet_cleaner_shrimp:    {name:'Scarlet Skunk Cleaner Shrimp',tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:2.5,min_gal:10, level:'Beginner', reef_safe:true,  salt:true,type:'invert', inv:true, note:'Sets up a cleaning station where fish queue to have parasites removed. Very peaceful. Vulnerable to copper medications. Keep in pairs.'},
  blood_shrimp:              {name:'Blood Fire Shrimp',          tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:2,  min_gal:10, level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, note:'Deep red with white spots and long white antennae. Shy but stunning. Hides in dark spots. Very sensitive to copper treatments.'},
  peppermint_shrimp:         {name:'Peppermint Shrimp',          tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:1.5,min_gal:10, level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, note:'Clear with red stripes. Prized for eating aiptasia pest anemones. Peaceful. Hides in crevices. Can occasionally nip at polyp corals when hungry.'},
  pistol_shrimp:             {name:'Pistol Shrimp',              tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:2,  min_gal:20, level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, note:'Forms a remarkable symbiotic burrow partnership with watchman gobies. Digs burrows and maintains them. Clicking sound is harmless.'},
  harlequin_shrimp:          {name:'Harlequin Shrimp',           tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:2,  min_gal:10, level:'Intermediate', reef_safe:'with_caution',salt:true,type:'invert', inv:true, note:'Stunning white with colorful spots. Feeds exclusively on living starfish — requires a steady supply of sacrificial starfish to survive.', incompat:{blue_linkia_star:'Harlequin Shrimp feeds exclusively on living starfish — will eat Blue Linkia.',sand_sifting_star:'Harlequin Shrimp feeds exclusively on living starfish.',brittle_star:'Harlequin Shrimp feeds exclusively on living starfish.',serpent_star:'Harlequin Shrimp feeds exclusively on living starfish.',chocolate_chip_star:'Harlequin Shrimp feeds exclusively on living starfish.'}},
  sexy_shrimp:               {name:'Sexy Shrimp',                tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:0.75,min_gal:10, level:'Beginner',    reef_safe:true,  salt:true,type:'invert', inv:true, note:'Tiny orange shrimp with white spots. Constantly bobs back and forth. Often found with anemones. Very peaceful nano reef shrimp.'},
  camelback_shrimp:          {name:'Camelback Shrimp',           tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:2,  min_gal:10, level:'Beginner',     reef_safe:'with_caution',salt:true,type:'invert', inv:true, note:'Humpbacked profile. May nip at soft polyp corals if hungry. Keep well-fed. Generally peaceful. Active at night.'},
  banded_coral_shrimp:       {name:'Banded Coral Shrimp',        tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:2.5,min_gal:10, level:'Beginner',     reef_safe:'with_caution',salt:true,type:'invert', inv:true, note:'Red and white banded. Pairs are territorial to each other. Keep one or mated pair only. May nip at small slow-moving fish.'},
  mantis_shrimp:             {name:'Mantis Shrimp',              tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:2,size_in:7,  min_gal:30, level:'Advanced',     reef_safe:false, salt:true,type:'invert', inv:true, eats_fish:true, eats_inv:true, note:'Fascinating but destructive. Smashers crack aquarium glass; spearers skewer fish. Species tank only. Never mix with other animals.'},
  ghost_shrimp_salt:         {name:'Ghost Shrimp (Marine)',      tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:1.5,min_gal:10, level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, note:'Clear with orange markings. Used as feeders or as part of CUC. Cheap and easy to source. Short lifespan in captivity.'},
  // --- Crabs ---
  emerald_crab:              {name:'Emerald Mithrax Crab',       tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:2,  min_gal:20, level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, note:'Green mottled crab. Prized for eating bubble algae (Valonia). Generally reef-safe. Keep one per 25 gallons.'},
  blue_leg_hermit:           {name:'Blue Leg Hermit Crab',       tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:0.5,min_gal:5,  level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, cuc:true, note:'Essential cleanup crew. Eats algae and detritus. Keep multiple empty shells to prevent stealing from other hermits.'},
  scarlet_hermit:            {name:'Scarlet Reef Hermit Crab',   tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:1,  min_gal:5,  level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, cuc:true, note:'Bright red legs. CUC essential. Excellent algae and detritus eater. Provides extra shell options for other hermits.'},
  halloween_hermit:          {name:'Halloween Hermit Crab',      tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:1.5,min_gal:5,  level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, cuc:true, note:'Orange and white banded legs. CUC. Active scavenger. Attractive and functional cleanup crew member.'},
  electric_orange_hermit:    {name:'Electric Orange Hermit',     tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:1,  min_gal:5,  level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, cuc:true, note:'Brilliant orange legs and antennae. CUC. Active and colorful cleanup crew addition. Easy care.'},
  sally_lightfoot_crab:      {name:'Sally Lightfoot Crab',       tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3,  min_gal:30, level:'Beginner',     reef_safe:'with_caution',salt:true,type:'invert', inv:true, note:'Interesting pattern. Fast and agile. Can become aggressive with age and may catch sleeping fish. Monitor behavior as it grows.'},
  porcelain_anemone_crab:    {name:'Porcelain Anemone Crab',     tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:1,  min_gal:10, level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, note:'Lives with anemones. Fan-like claws sweep plankton. Peaceful and interesting. Often sold in pairs. Very reef-safe.'},
  pom_pom_crab:              {name:'Pom Pom Crab',               tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:1,  min_gal:10, level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, note:'Carries small anemones in each claw for defense — looks like it holds pom-poms. Fascinating and peaceful. Nano reef favorite.'},
  arrow_crab:                {name:'Arrow Crab',                 tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3,  min_gal:30, level:'Beginner',     reef_safe:'with_caution',salt:true,type:'invert', inv:true, note:'Long triangular body and spidery legs. Eats bristle worms. May catch and eat small slow fish like seahorses. Generally reef-safe.'},
  horseshoe_crab:            {name:'Horseshoe Crab',             tmin:70,tmax:80,pmin:8.0,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:6,  min_gal:50, level:'Intermediate', reef_safe:true,  salt:true,type:'invert', inv:true, note:'Ancient living fossil. Requires deep sand to burrow. Sand sifter. Can flip over and get trapped — righted by other tank inhabitants.'},
  // --- Snails ---
  turbo_snail:               {name:'Turbo Snail',                tmin:72,tmax:80,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:2,  min_gal:5,  level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, cuc:true, note:'Powerhouse algae grazer. Can knock over coral frags if too many are kept. Prefers cooler water. Add 1 per 5 gallons for heavy algae.'},
  nassarius_snail:           {name:'Nassarius Snail',            tmin:72,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:0.5,min_gal:5,  level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, cuc:true, note:'Buries in sand and emerges rapidly when food hits the water. Excellent sandbed scavenger. Essential CUC for sandbed tanks.'},
  astrea_snail:              {name:'Astrea Snail',               tmin:72,tmax:80,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:0.75,min_gal:5, level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, cuc:true, note:'Star-shaped shell. Good algae grazer on glass and rocks. Cannot right itself if flipped — may need manual assistance.'},
  trochus_snail:             {name:'Trochus Snail',              tmin:72,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:1,  min_gal:5,  level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, cuc:true, note:'Cone-shaped shell. Can right itself when flipped unlike astrea. Good grazer. Reproduces in captivity. Recommended CUC member.'},
  cerith_snail:              {name:'Cerith Snail',               tmin:72,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:1,  min_gal:5,  level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, cuc:true, note:'Long spiral shell. Excellent at cleaning sand surface and detritus. Very active. Reproduces in captivity. Great versatile CUC.'},
  nerite_snail_salt:         {name:'Nerite Snail (Marine)',      tmin:72,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:0.75,min_gal:5, level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, cuc:true, note:'Patterned shell. Excellent film algae grazer on glass and surfaces. Some breed in saltwater. Good CUC.'},
  margarita_snail:           {name:'Margarita Snail',            tmin:65,tmax:76,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:0.75,min_gal:5, level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, cuc:true, note:'Best in cooler tanks. Excellent algae grazer. Will not thrive at high temperatures. Good for systems under 76 F.'},
  fighting_conch:            {name:'Fighting Conch',             tmin:72,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, cuc:true, note:'Large and active sand-sifter. Grazes detritus and algae from the sand bed. Peaceful despite the name. Good for sandbed maintenance.'},
  tiger_conch:               {name:'Tiger Conch',                tmin:72,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, cuc:true, note:'Tiger-striped shell. Sand-sifter and detritus eater. Similar to fighting conch. Good sand bed cleanup crew member.'},
  // --- Echinoderms ---
  tuxedo_urchin:             {name:'Tuxedo Urchin',              tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, note:'Blue with black spines arranged in a tuxedo pattern. Excellent algae grazer. Carries debris as camouflage. Reef-safe and interesting.'},
  longspine_urchin:          {name:'Long-Spine Urchin',          tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:6,  min_gal:50, level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, note:'Dramatic long black spines. Spines are sharp — place carefully. Voracious algae grazer. Needs ample space and food.'},
  shortspine_urchin:         {name:'Short-Spine Urchin',         tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:3,  min_gal:20, level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, note:'Short dense spines. Less hazardous than long-spine urchin. Good algae control. Interesting behavior as it carries shells and coral rubble.'},
  sand_sifting_star:         {name:'Sand Sifting Starfish',      tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:6,  min_gal:50, level:'Intermediate', reef_safe:'with_caution',salt:true,type:'invert', inv:true, note:'Excellent sandbed cleaner but depletes beneficial microfauna populations over time. Best in large established tanks with deep sand beds.'},
  brittle_star:              {name:'Brittle Starfish',           tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:6,  min_gal:20, level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, cuc:true, note:'Hides in rocks during the day, forages at night. Great scavenger and CUC. Regenerates arms when damaged. Reef-safe.'},
  chocolate_chip_star:       {name:'Chocolate Chip Starfish',    tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:7,  min_gal:50, level:'Beginner',     reef_safe:false, salt:true,type:'invert', inv:true, note:'Pretty but very destructive in reef tanks. Eats corals, anemones and clams. FOWLR only. Very popular but misrepresented as reef-safe.', incompat:{bubble_tip_anemone:'Chocolate Chip Starfish eats anemones.',long_tentacle_anemone:'Chocolate Chip Starfish eats anemones.',carpet_anemone:'Chocolate Chip Starfish eats anemones.',maxima_clam:'Chocolate Chip Starfish eats clams.',squamosa_clam:'Chocolate Chip Starfish eats clams.',derasa_clam:'Chocolate Chip Starfish eats clams.'}},
  serpent_star:              {name:'Serpent Starfish',           tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:8,  min_gal:30, level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, cuc:true, note:'Long smooth arms. Active scavenger and detritus eater. More active than brittle stars. Good CUC in a reef tank.'},
  blue_linkia_star:          {name:'Blue Linkia Starfish',       tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:10, min_gal:75, level:'Advanced',     reef_safe:true,  salt:true,type:'invert', inv:true, note:'Vibrant blue. Very delicate — requires slow acclimation and pristine water. Can starve in tanks without sufficient microbial life. Expert care.'},
  sea_cucumber:              {name:'Sea Cucumber',               tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:1,size_in:12, min_gal:50, level:'Intermediate', reef_safe:'with_caution',salt:true,type:'invert', inv:true, note:'Sand sifter and detritus eater. If stressed, it can eviscerate and release toxins (holothurin) that kill all tank inhabitants. Handle with great care.'},
  // --- Clams & Bivalves ---
  maxima_clam:               {name:'Maxima Clam',                tmin:75,tmax:82,pmin:8.2,pmax:8.4,gmin:34,gmax:36,bioload:0,size_in:12, min_gal:50, level:'Intermediate', reef_safe:true,  salt:true,type:'invert', inv:true, note:'Vibrant mantle in blue, gold or purple. Needs very strong lighting and excellent water quality. Requires calcium and alkalinity supplementation.'},
  squamosa_clam:             {name:'Squamosa Clam',              tmin:75,tmax:82,pmin:8.2,pmax:8.4,gmin:34,gmax:36,bioload:0,size_in:16, min_gal:70, level:'Intermediate', reef_safe:true,  salt:true,type:'invert', inv:true, note:'Scalloped shell edges. More forgiving than maxima — tolerates lower light. Good beginner clam. Grows large.'},
  derasa_clam:               {name:'Derasa Clam',                tmin:75,tmax:82,pmin:8.2,pmax:8.4,gmin:34,gmax:36,bioload:0,size_in:20, min_gal:100,level:'Intermediate', reef_safe:true,  salt:true,type:'invert', inv:true, note:'Smooth shell edges. Very large and fast growing. Most tolerant of the Tridacna clams. Best suited for larger reef tanks.'},
  flame_scallop:             {name:'Flame Scallop',              tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:0,size_in:3,  min_gal:30, level:'Advanced',     reef_safe:true,  salt:true,type:'invert', inv:true, note:'Vivid red mantle. Non-photosynthetic filter feeder. Needs phytoplankton and zooplankton target feeding. Short lifespan in many systems.'},
  // --- Worms & Others ---
  feather_duster:            {name:'Feather Duster Worm',        tmin:72,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:0,size_in:4,  min_gal:10, level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, note:'Feathery crown fans in and out. Filter feeder. Retreats into tube when disturbed. Reef-safe and interesting. No special care needed.'},
  christmas_tree_worm:       {name:'Christmas Tree Worm',        tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:0,size_in:1.5,min_gal:30, level:'Intermediate', reef_safe:true,  salt:true,type:'invert', inv:true, note:'Lives within stony coral (usually Porites). Double spiral crown in vivid colors. Very sensitive to water quality. Beautiful addition to a reef.'},
  tube_worm:                 {name:'Tube Worm (Protula)',        tmin:75,tmax:82,pmin:8.1,pmax:8.4,gmin:33,gmax:36,bioload:0,size_in:3,  min_gal:10, level:'Beginner',     reef_safe:true,  salt:true,type:'invert', inv:true, note:'Builds a calcium carbonate tube attached to rock. Extends feathery gills to filter feed. Reef-safe. Needs plankton for feeding.'}
};

// Breeding behaviour — assigned post-definition to keep SP entries readable
var SP_BREEDS = {
  guppy:             {breeds:'Easy',     fry_fate:'eaten',   breed_note:'Livebearer — drops fry every 4-6 weeks. Fry eaten in community tanks unless separated.', breed_cond:{pair:true,ratio:'1M:2F'}},
  molly:             {breeds:'Easy',     fry_fate:'eaten',   breed_note:'Livebearer — frequent fry producer. Keep one male to two or three females.', breed_cond:{pair:true,ratio:'1M:3F'}},
  platy:             {breeds:'Easy',     fry_fate:'eaten',   breed_note:'Livebearer — prolific and easy. Fry eaten in community tanks unless removed.', breed_cond:{pair:true,ratio:'1M:3F'}},
  swordtail:         {breeds:'Easy',     fry_fate:'eaten',   breed_note:'Livebearer — breeds readily. Males fight each other; keep only one male.', breed_cond:{pair:true,ratio:'1M:3F'}},
  endlers_livebearer:{breeds:'Easy',     fry_fate:'eaten',   breed_note:'Livebearer — breeds constantly. Fry at risk in community tanks.', breed_cond:{pair:true,ratio:'1M:3F'}},
  cherry_shrimp:     {breeds:'Easy',     fry_fate:'eaten',   breed_note:'Colony grows on its own. Berried females visibly carry eggs. Fry eaten by most fish.'},
  blue_velvet_shrimp:{breeds:'Easy',     fry_fate:'eaten',   breed_note:'Colony grows on its own. Same ease as Cherry Shrimp.'},
  snowball_shrimp:   {breeds:'Easy',     fry_fate:'eaten',   breed_note:'Colony grows naturally. Fry at risk from fish.'},
  crystal_shrimp:    {breeds:'Moderate', fry_fate:'hidden',  breed_note:'Breeds in soft acidic water. Colony grows slowly. Keep fish out to protect fry.', breed_cond:{pmax:6.5,gmax:6}},
  ghost_shrimp:      {breeds:'Rare',     fry_fate:'eaten',   breed_note:'Larvae need brackish water to survive. Fry rarely make it in a freshwater home tank.'},
  amano_shrimp:      {breeds:'Rare',     fry_fate:'eaten',   breed_note:'Larvae require marine water. Virtually impossible to breed in a home aquarium.'},
  ramshorn_snail:    {breeds:'Easy',     fry_fate:'hidden',  breed_note:'Hermaphrodite — multiplies rapidly if overfed. Population self-regulates if food is controlled.'},
  trumpet_snail:     {breeds:'Easy',     fry_fate:'hidden',  breed_note:'Hermaphrodite — multiplies rapidly if overfed. Useful substrate aerator.'},
  bladder_snail:     {breeds:'Easy',     fry_fate:'hidden',  breed_note:'Hermaphrodite — very fast breeder. Population explodes with overfeeding.'},
  pond_snail:        {breeds:'Easy',     fry_fate:'hidden',  breed_note:'Hermaphrodite — fast breeder. Control food to prevent overpopulation.'},
  mystery_snail:     {breeds:'Easy',     fry_fate:'hidden',  breed_note:'Lays pink egg clusters above the waterline. Easy to remove if unwanted. Will not overpopulate.', breed_cond:{pair:true,ratio:'1M:1F'}},
  cpo_crayfish:      {breeds:'Easy',     fry_fate:'hidden',  breed_note:'Female carries eggs under tail for 3-4 weeks. Fry are miniature adults. Remove male after mating to protect female.', breed_cond:{pair:true,ratio:'1M:1F'}},
  electric_blue_crayfish: {breeds:'Moderate', fry_fate:'hidden', breed_note:'Female carries eggs under tail. Remove male after mating — he may cannibalize. Fry grow quickly.', breed_cond:{pair:true,ratio:'1M:1F'}},
  marbled_crayfish:  {breeds:'Easy',     fry_fate:'hidden',  breed_note:'Reproduces alone — no male needed (parthenogenesis). All offspring are female clones. Can overpopulate quickly.'},
  red_swamp_crayfish: {breeds:'Easy',    fry_fate:'hidden',  breed_note:'Prolific breeder. Female carries large clutch under tail. Fry are miniature adults. Separate if unwanted.', breed_cond:{pair:true,ratio:'1M:1F'}},
  white_specter_crayfish: {breeds:'Easy', fry_fate:'hidden', breed_note:'Same as red swamp crayfish — prolific breeder. Female carries eggs under tail.', breed_cond:{pair:true,ratio:'1M:1F'}},
  brazos_dwarf_crayfish: {breeds:'Moderate', fry_fate:'hidden', breed_note:'Female carries eggs under tail. Cooler water (65-70°F) encourages breeding. Fry are miniature adults.', breed_cond:{pair:true,ratio:'1M:1F'}},
  cajun_dwarf_crayfish: {breeds:'Moderate', fry_fate:'hidden', breed_note:'Female carries eggs under tail. Provide hiding spots for juveniles. Fry are miniature adults.', breed_cond:{pair:true,ratio:'1M:1F'}},
  red_claw_crayfish: {breeds:'Moderate', fry_fate:'hidden',  breed_note:'Female carries a large clutch under tail for 6-8 weeks. Fry grow slowly. Provide hiding spots to reduce cannibalism.', breed_cond:{pair:true,ratio:'1M:1F'}},
  ivory_mystery:     {breeds:'Easy',     fry_fate:'hidden',  breed_note:'Lays egg clusters above the waterline. Easy to remove if unwanted.', breed_cond:{pair:true,ratio:'1M:1F'}},
  gold_mystery:      {breeds:'Easy',     fry_fate:'hidden',  breed_note:'Lays egg clusters above the waterline. Easy to remove if unwanted.', breed_cond:{pair:true,ratio:'1M:1F'}},
  spike_apple_snail: {breeds:'Easy',     fry_fate:'hidden',  breed_note:'Lays eggs above the waterline. Plant-safe apple snail.', breed_cond:{pair:true,ratio:'1M:1F'}},
  giant_apple_snail: {breeds:'Easy',     fry_fate:'hidden',  breed_note:'Lays bright pink egg clusters above the waterline.', breed_cond:{pair:true,ratio:'1M:1F'}},
  rabbit_snail:      {breeds:'Easy',     fry_fate:'hidden',  breed_note:'Live-bearing — produces single fully-formed young. Very slow rate, will not overpopulate.'},
  trapdoor_snail:    {breeds:'Easy',     fry_fate:'hidden',  breed_note:'Live-bearing. Slow reproducer — rarely overpopulates.'},
  chocolate_rabbit_snail:{breeds:'Easy', fry_fate:'hidden',  breed_note:'Live-bearing rabbit snail. Slow rate, will not overpopulate.'},
  assassin_snail:    {breeds:'Moderate', fry_fate:'hidden',  breed_note:'Lays individual eggs slowly. Rarely overpopulates. Needs a pair.', breed_cond:{pair:true,ratio:'1M:1F'}},
  corydoras:         {breeds:'Moderate', fry_fate:'eaten',   breed_note:'Egg scatterer — a cool water change triggers spawning. Eggs eaten in community tanks.', breed_cond:{tmax:76}},
  panda_corydoras:   {breeds:'Moderate', fry_fate:'eaten',   breed_note:'Egg scatterer — cool water change triggers spawning.', breed_cond:{tmax:74}},
  peppered_corydoras:{breeds:'Moderate', fry_fate:'eaten',   breed_note:'Egg scatterer — cool water change triggers spawning.', breed_cond:{tmax:72}},
  sterbai_corydoras: {breeds:'Moderate', fry_fate:'eaten',   breed_note:'Warm-water cory. Cool water change triggers spawning.', breed_cond:{tmax:80}},
  pygmy_corydoras:   {breeds:'Moderate', fry_fate:'eaten',   breed_note:'Egg scatterer — tiny cory. Eggs scattered on glass. Raise fry separately.'},
  ram_cichlid:       {breeds:'Moderate', fry_fate:'guarded', breed_note:'Pair bonds and spawns on flat surfaces. Parents guard eggs aggressively. Breeding triggers increased aggression.', breed_cond:{tmin:82,pmax:6.8,gmax:8,pair:true,ratio:'1M:1F'}},
  electric_blue_ram: {breeds:'Moderate', fry_fate:'guarded', breed_note:'Same behaviour as German Blue Ram. Pair spawns and guards eggs. Very sensitive to water quality during breeding.', breed_cond:{tmin:82,pmax:6.8,gmax:8,pair:true,ratio:'1M:1F'}},
  bolivian_ram:      {breeds:'Moderate', fry_fate:'guarded', breed_note:'More forgiving than German Blue Ram. Pair spawns on flat surfaces and guards fry.', breed_cond:{pair:true,ratio:'1M:1F'}},
  convict_cichlid:   {breeds:'Easy',     fry_fate:'guarded', breed_note:'One of the easiest cichlids to breed. Prolific — both parents defend eggs fiercely. Becomes very aggressive when breeding.', breed_cond:{pair:true,ratio:'1M:1F'}},
  firemouth_cichlid: {breeds:'Moderate', fry_fate:'guarded', breed_note:'Pair bond forms naturally. Lays eggs on flat surfaces. Breeding increases territorial aggression.', breed_cond:{pair:true,ratio:'1M:1F'}},
  african_cichlid:   {breeds:'Moderate', fry_fate:'guarded', breed_note:'Mouthbrooder — female holds eggs and fry in her mouth for weeks. Needs a harem ratio.', breed_cond:{pair:true,ratio:'1M:3F'}},
  peacock_cichlid:   {breeds:'Moderate', fry_fate:'guarded', breed_note:'Mouthbrooder — female holds eggs in her mouth. Males display intensely when ready.', breed_cond:{pair:true,ratio:'1M:3F'}},
  oscar:             {breeds:'Moderate', fry_fate:'guarded', breed_note:'Pair spawns on a flat surface and guards eggs. Difficult to sex — buy 6 juveniles and let them pair naturally.', breed_cond:{pair:true,ratio:'1M:1F'}},
  angelfish:         {breeds:'Moderate', fry_fate:'guarded', breed_note:'Pair bonds and lays eggs on flat surfaces or plants. Parents guard eggs. Fry need separation in a community tank.', breed_cond:{tmin:78,pmax:7.0,pair:true,ratio:'1M:1F'}},
  discus:            {breeds:'Rare',     fry_fate:'guarded', breed_note:'Very difficult — requires pristine water, conditioning diet, and a bonded pair. Young feed on parental skin secretions.', breed_cond:{tmin:84,pmax:6.5,gmax:4,pair:true,ratio:'1M:1F'}},
  neon_tetra:        {breeds:'Rare',     fry_fate:'eaten',   breed_note:'Requires very soft acidic water and a dedicated breeding tank. Eggs eaten immediately in community tanks.', breed_cond:{pmax:6.5,gmax:4}},
  cardinal_tetra:    {breeds:'Rare',     fry_fate:'eaten',   breed_note:'Even harder than Neon Tetra. Requires very soft acidic dim water. Not practical without a specialist setup.', breed_cond:{pmax:6.5,gmax:4}},
  ember_tetra:       {breeds:'Moderate', fry_fate:'eaten',   breed_note:'Can spawn in a heavily planted tank. Eggs scattered among plants. Fry eaten in community tanks.', breed_cond:{pmax:6.8,gmax:8}},
  zebra_danio:       {breeds:'Easy',     fry_fate:'eaten',   breed_note:'Prolific egg scatterer — spawns readily. Parents eat eggs immediately. Separate tank needed to raise fry.'},
  celestial_pearl_danio:{breeds:'Moderate',fry_fate:'eaten', breed_note:'Spawns in a planted tank. Eggs hidden among plants. Fry eaten in community tanks.'},
  pearl_danio:       {breeds:'Moderate', fry_fate:'eaten',   breed_note:'Egg scatterer similar to Zebra Danio. Separate breeding tank needed to raise fry.'},
  medaka:            {breeds:'Easy',     fry_fate:'hidden',  breed_note:'Female carries egg clusters on belly after spawning. Eggs hatch in 10-14 days. Fry eat infusoria or powdered food.', breed_cond:{pair:true,ratio:'1M:2F'}},
  blue_medaka:       {breeds:'Easy',     fry_fate:'hidden',  breed_note:'Identical to standard Medaka — female carries eggs on belly. Fry are tiny and need powdered food.', breed_cond:{pair:true,ratio:'1M:2F'}},
  white_medaka:      {breeds:'Easy',     fry_fate:'hidden',  breed_note:'Identical to standard Medaka — female carries eggs on belly until they hatch.', breed_cond:{pair:true,ratio:'1M:2F'}},
  koi_medaka:        {breeds:'Easy',     fry_fate:'hidden',  breed_note:'Identical to standard Medaka. Colour patterns do not always breed true — fry may vary in pattern.', breed_cond:{pair:true,ratio:'1M:2F'}},
  betta:             {breeds:'Moderate', fry_fate:'guarded', breed_note:'Male builds a bubble nest. Eggs and fry guarded by male. Remove female immediately after spawning.', breed_cond:{tmin:78,pair:true,ratio:'1M:1F'}},
  dwarf_gourami:     {breeds:'Moderate', fry_fate:'guarded', breed_note:'Male builds bubble nest. Remove female after spawning as male may harass her.', breed_cond:{pair:true,ratio:'1M:1F'}},
  honey_gourami:     {breeds:'Moderate', fry_fate:'guarded', breed_note:'Bubble nest builder. Male guards nest. Less aggressive than Dwarf Gourami.', breed_cond:{pair:true,ratio:'1M:1F'}},
  sparkling_gourami: {breeds:'Moderate', fry_fate:'guarded', breed_note:'Bubble nest builder. Male guards eggs. Best bred in a species-only tank.', breed_cond:{pair:true,ratio:'1M:1F'}},
  african_dwarf_frog:{breeds:'Moderate', fry_fate:'eaten',   breed_note:'Will amplexus and lay floating eggs. Tadpoles are very difficult to raise in a community tank.'},
  // Additional species missing from initial list
  otocinclus:        {breeds:'Rare',     fry_fate:'hidden',  breed_note:'Rarely bred in captivity. Needs a group, well-planted tank, and a cool water change trigger.', breed_cond:{tmax:75}},
  white_cloud_minnow:{breeds:'Easy',     fry_fate:'eaten',   breed_note:'Prolific egg scatterer. Spawns readily in cool water. Fry hidden among fine plants but eaten if hungry.', breed_cond:{tmax:68}},
  harlequin_rasbora: {breeds:'Moderate', fry_fate:'hidden',  breed_note:'Lays eggs on underside of broad-leaved plants (Anubias, Cryptocoryne). Needs soft acidic water.', breed_cond:{pmax:6.8,gmax:8}},
  chili_rasbora:     {breeds:'Moderate', fry_fate:'eaten',   breed_note:'Egg scatterer. Spawns among fine plants in soft acidic water. Fry tiny and easily eaten.', breed_cond:{pmax:6.5,gmax:6}},
  blue_gourami:      {breeds:'Moderate', fry_fate:'guarded', breed_note:'Male builds a large bubble nest. Guards eggs aggressively. Remove female after spawning.', breed_cond:{pair:true,ratio:'1M:1F'}},
  pearl_gourami:     {breeds:'Moderate', fry_fate:'guarded', breed_note:'Bubble nest builder. One of the easier gouramis to breed. Male guards nest.', breed_cond:{pair:true,ratio:'1M:1F'}},
  paradise_fish:     {breeds:'Easy',     fry_fate:'guarded', breed_note:'Bubble nest builder. One of the first fish bred in captivity. Male is very aggressive after spawning — remove female immediately.', breed_cond:{pair:true,ratio:'1M:1F'}},
  black_devil_snail: {breeds:'Easy',     fry_fate:'hidden',  breed_note:'Live-bearing — produces single fully-formed young. Slow reproducer, will not overpopulate.'},
  pagoda_snail:      {breeds:'Moderate', fry_fate:'hidden',  breed_note:'Live-bearing but reproduces slowly. Needs clean well-oxygenated water.'},
  rosy_barb:         {breeds:'Moderate', fry_fate:'eaten',   breed_note:'Egg scatterer in cooler water. Males turn vivid red when in breeding condition.', breed_cond:{tmax:72}},
  tiger_barb:        {breeds:'Moderate', fry_fate:'eaten',   breed_note:'Egg scatterer — spawns over plants or spawning mop. Fry eaten in community tanks.', breed_cond:{pmax:7.0,gmax:10}},
  red_cherry_barb:   {breeds:'Moderate', fry_fate:'eaten',   breed_note:'Egg scatterer. Males turn bright red when in breeding condition. Fry eaten in community tanks.'},
  checker_barb:      {breeds:'Moderate', fry_fate:'eaten',   breed_note:'Egg scatterer. Males develop orange-red coloring when in condition.'},
  odessa_barb:       {breeds:'Moderate', fry_fate:'eaten',   breed_note:'Egg scatterer. Males display brilliant red blaze when ready to breed.'},
  black_ruby_barb:   {breeds:'Moderate', fry_fate:'eaten',   breed_note:'Egg scatterer. Males turn stunning ruby-black when breeding. Fry eaten in community tanks.'},
  congo_tetra:       {breeds:'Moderate', fry_fate:'eaten',   breed_note:'Egg scatterer over fine plants. Males display flowing fins during courtship. Separate tank needed to raise fry.', breed_cond:{pmax:7.0,gmax:12}},
  // Additional species — M:F ratio guidance
  scarlet_badis:     {breeds:'Moderate', fry_fate:'hidden',  breed_note:'Male guards eggs in a small cave. Males are extremely territorial — one male per small tank is safest.', breed_cond:{pair:true,ratio:'1M:3F'}},
  badis:             {breeds:'Moderate', fry_fate:'hidden',  breed_note:'Male guards eggs in a hiding spot. Very territorial with other males — one male per tank unless the tank is very large.', breed_cond:{pair:true,ratio:'1M:3F'}},
  thick_lipped_gourami:{breeds:'Moderate',fry_fate:'guarded',breed_note:'Bubble nest builder. Male guards nest. Remove female after spawning to prevent harassment.', breed_cond:{pair:true,ratio:'1M:2F'}},
  banded_gourami:    {breeds:'Moderate', fry_fate:'guarded', breed_note:'Bubble nest builder. Male guards eggs. Remove female once nest is established.', breed_cond:{pair:true,ratio:'1M:2F'}},
  moonlight_gourami: {breeds:'Moderate', fry_fate:'guarded', breed_note:'Bubble nest builder. Male becomes aggressive after spawning. Remove female.', breed_cond:{pair:true,ratio:'1M:2F'}},
  kissing_gourami:   {breeds:'Moderate', fry_fate:'eaten',   breed_note:'Egg scatterer. The kissing behaviour is territorial fighting, not courtship. Eggs scattered and eaten.', breed_cond:{pair:true,ratio:'1M:2F'}},
  giant_gourami:     {breeds:'Moderate', fry_fate:'guarded', breed_note:'Builds a large nest from plant material. Male guards eggs aggressively.', breed_cond:{pair:true,ratio:'1M:1F'}},
  boesemani_rainbow: {breeds:'Moderate', fry_fate:'hidden',  breed_note:'Egg scatterer in fine plants. Fry tiny and rarely survive in community tanks. Keep more females to reduce male competition.', breed_cond:{pair:true,ratio:'1M:2F'}},
  neon_rainbowfish:  {breeds:'Easy',     fry_fate:'hidden',  breed_note:'Egg scatterer. Males display intensely for females. Keep more females to reduce male stress on any one female.', breed_cond:{pair:true,ratio:'1M:2F'}},
  striped_panchax:   {breeds:'Moderate', fry_fate:'hidden',  breed_note:'Egg depositor near the surface. Males fight over females — keep more females to reduce aggression.', breed_cond:{pair:true,ratio:'1M:2F'}},
  orange_chromide:   {breeds:'Moderate', fry_fate:'guarded', breed_note:'Indian cichlid. Bonded pair spawns on a flat surface and guards fry together. Both parents very attentive.', breed_cond:{pair:true,ratio:'1M:1F'}},
  green_chromide:    {breeds:'Moderate', fry_fate:'guarded', breed_note:'Large Indian cichlid. Strong pair bond. Both parents guard eggs and fry. Very protective during breeding.', breed_cond:{pair:true,ratio:'1M:1F'}},
  dwarf_puffer:      {breeds:'Moderate', fry_fate:'hidden',  breed_note:'Male guards nest site and eggs. Difficult to breed in captivity. Needs live foods to trigger spawning.', breed_cond:{pair:true,ratio:'1M:1F'}},
  indian_puffer:     {breeds:'Moderate', fry_fate:'hidden',  breed_note:'Male guards eggs. Breeding rarely achieved in captivity.', breed_cond:{pair:true,ratio:'1M:1F'}},
  rainbow_snakehead: {breeds:'Moderate', fry_fate:'guarded', breed_note:'Pair spawns at the surface. Male guards egg mass. Remove female in small tanks after spawning.', breed_cond:{pair:true,ratio:'1M:1F'}},
  andrao_snakehead:  {breeds:'Moderate', fry_fate:'guarded', breed_note:'Pair spawns near the surface. Male guards eggs.', breed_cond:{pair:true,ratio:'1M:1F'}},
  bengal_danio:      {breeds:'Easy',     fry_fate:'eaten',   breed_note:'Prolific egg scatterer. Spawns readily. Fry eaten in community tanks — separate tank needed to raise them.'},
  slender_rasbora:   {breeds:'Moderate', fry_fate:'eaten',   breed_note:'Egg scatterer in fine plants. Fry eaten in community tanks.'},
  // ===== MARINE SPECIES =====
  ocellaris_clownfish: {breeds:'Moderate', fry_fate:'guarded', breed_note:'Pairs bond for life. Spawn on a flat rock or tile near the anemone. Male guards and fans the orange egg clutch (~100-200 eggs). Larvae hatch after ~8 days and need rotifers as first food. Tank-bred pairs spawn reliably once settled.', breed_cond:{pair:true,ratio:'1M:1F'}},
  percula_clownfish:   {breeds:'Moderate', fry_fate:'guarded', breed_note:'Identical breeding behaviour to Ocellaris. Pairs spawn on flat rock. Male guards egg clutch. Larvae need rotifers. Very rewarding to breed in a home reef.', breed_cond:{pair:true,ratio:'1M:1F'}},
  maroon_clownfish:    {breeds:'Moderate', fry_fate:'guarded', breed_note:'The female is significantly larger and dominant — she will attack the male if stressed. Pair needs to be matched young. Clutches can exceed 1,000 eggs. Male guards the nest obsessively. Tank-bred pairs are more reliably compatible than wild-caught pairs.', breed_cond:{pair:true,ratio:'1M:1F'}},
  bangaii_cardinalfish:{breeds:'Easy',     fry_fate:'guarded', breed_note:'One of the easiest marine fish to breed. Male is a mouthbrooder — he holds the fertilised eggs and fry in his mouth for ~3 weeks, fasting the whole time. Fry emerge large enough to eat baby brine shrimp immediately. No special larvae phase needed.', breed_cond:{pair:true,ratio:'1M:1F'}},
  neon_dottyback:      {breeds:'Moderate', fry_fate:'guarded', breed_note:'Pair spawns in a PVC tube or small cave. Male guards the egg mass. Larvae are tiny and challenging to raise — need rotifers initially. Captive-bred specimens are more docile than wild-caught.', breed_cond:{pair:true,ratio:'1M:1F'}},
  orchid_dottyback:    {breeds:'Moderate', fry_fate:'guarded', breed_note:'Same breeding pattern as Neon Dottyback. Pair spawns in a tube or cave. Male guards eggs. Larvae need rotifers. Worth attempting in a dedicated breeding setup.', breed_cond:{pair:true,ratio:'1M:1F'}},
  // ===== LIVEBEARER VARIANTS =====
  black_molly:       {breeds:'Easy', fry_fate:'eaten', breed_note:'Livebearer. Drops free-swimming fry every 4-6 weeks once mature. No parental care — remove fry to a breeder box or planted refuge. Very prolific. Keep 1 male to 3+ females to reduce harassment.', breed_cond:{ratio:'1M:3F'}},
  dalmatian_molly:   {breeds:'Easy', fry_fate:'eaten', breed_note:'Same breeding behaviour as Black Molly. Livebearer — drops fry regularly. Fry are hardy and grow quickly on powdered food.', breed_cond:{ratio:'1M:3F'}},
  gold_molly:        {breeds:'Easy', fry_fate:'eaten', breed_note:'Same breeding behaviour as standard Molly. Livebearer. Very prolific — a single female can produce dozens of fry per drop.', breed_cond:{ratio:'1M:3F'}},
  balloon_molly:     {breeds:'Easy', fry_fate:'eaten', breed_note:'Same breeding behaviour as standard Molly. Livebearer. The rounded body shape does not affect fertility or fry viability.', breed_cond:{ratio:'1M:3F'}},
  sailfin_molly:     {breeds:'Easy', fry_fate:'eaten', breed_note:'Same livebearer behaviour as shortfin Molly but produces larger fry due to bigger body size. Fry are hardy and grow quickly.', breed_cond:{ratio:'1M:3F'}},
  lyretail_molly:    {breeds:'Easy', fry_fate:'eaten', breed_note:'Same breeding behaviour as standard Molly. Livebearer — drops live fry every 4-6 weeks.', breed_cond:{ratio:'1M:3F'}},
  sunset_platy:      {breeds:'Easy', fry_fate:'eaten', breed_note:'Livebearer. Drops free-swimming fry every 4-6 weeks. Fry are robust and survive well with floating plants for cover.', breed_cond:{ratio:'1M:3F'}},
  blue_wag_platy:    {breeds:'Easy', fry_fate:'eaten', breed_note:'Same breeding behaviour as standard Platy. Livebearer — prolific and easy to breed.', breed_cond:{ratio:'1M:3F'}},
  highfin_platy:     {breeds:'Easy', fry_fate:'eaten', breed_note:'Same breeding behaviour as standard Platy. Livebearer. The extended fin is passed on to roughly half the fry.', breed_cond:{ratio:'1M:3F'}},
  mickey_mouse_platy:{breeds:'Easy', fry_fate:'eaten', breed_note:'Same breeding behaviour as standard Platy. The Mickey Mouse tail marking breeds true in offspring.', breed_cond:{ratio:'1M:3F'}},
  red_swordtail:     {breeds:'Easy', fry_fate:'eaten', breed_note:'Livebearer. Males develop the sword tail extension at ~3-4 months. Drops fry every 4-6 weeks. Fry are robust and large enough to escape most adult fish.', breed_cond:{ratio:'1M:3F'}},
  green_swordtail:   {breeds:'Easy', fry_fate:'eaten', breed_note:'Base Swordtail species. Livebearer — same prolific breeding behaviour as colour variants.', breed_cond:{ratio:'1M:3F'}},
  pineapple_swordtail:{breeds:'Easy', fry_fate:'eaten', breed_note:'Same breeding behaviour as standard Swordtail. Livebearer — colour breeds mostly true in offspring.', breed_cond:{ratio:'1M:3F'}},
  highfin_swordtail: {breeds:'Easy', fry_fate:'eaten', breed_note:'Same breeding behaviour as standard Swordtail. The extended dorsal fin is heritable.', breed_cond:{ratio:'1M:3F'}},
  lyretail_swordtail:{breeds:'Easy', fry_fate:'eaten', breed_note:'Same breeding behaviour as standard Swordtail. Both upper and lower tail extensions are heritable.', breed_cond:{ratio:'1M:3F'}},
  moscow_guppy:      {breeds:'Easy', fry_fate:'eaten', breed_note:'Livebearer — same prolific breeding as standard Guppy. The Moscow Blue strain requires selective breeding to maintain colour depth across generations.', breed_cond:{ratio:'1M:3F'}},
  tuxedo_guppy:      {breeds:'Easy', fry_fate:'eaten', breed_note:'Livebearer. Tuxedo pattern breeds partially true — expect variation in offspring colouration.', breed_cond:{ratio:'1M:3F'}},
  cobra_guppy:       {breeds:'Easy', fry_fate:'eaten', breed_note:'Livebearer. Cobra/snakeskin pattern requires selective line-breeding to maintain in successive generations.', breed_cond:{ratio:'1M:3F'}},
  // ===== NEOCARIDINA VARIANTS =====
  blue_dream_shrimp:    {breeds:'Easy', fry_fate:'guarded', breed_note:'Neocaridina variant. Same breeding behaviour as Cherry Shrimp. Female carries eggs under abdomen for ~3-4 weeks. Miniature fully-formed shrimplets emerge. Colour breeds true with selective pairing.', breed_cond:{ratio:'1M:3F'}},
  yellow_shrimp:        {breeds:'Easy', fry_fate:'guarded', breed_note:'Same breeding behaviour as Cherry Shrimp. Drops 20-30 shrimplets per clutch. Colour breeds reliably true.', breed_cond:{ratio:'1M:3F'}},
  orange_sakura_shrimp: {breeds:'Easy', fry_fate:'guarded', breed_note:'Same breeding behaviour as Cherry Shrimp. Very prolific in stable water. Colour breeds true with selective pairing.', breed_cond:{ratio:'1M:3F'}},
  green_jade_shrimp:    {breeds:'Easy', fry_fate:'guarded', breed_note:'Same breeding behaviour as Cherry Shrimp. The green colour is recessively expressed — best bred in a species-only tank to maintain colour.', breed_cond:{ratio:'1M:3F'}},
  black_rose_shrimp:    {breeds:'Easy', fry_fate:'guarded', breed_note:'Same breeding behaviour as Cherry Shrimp. Very dark, almost solid-black offspring possible with selective breeding.', breed_cond:{ratio:'1M:3F'}},
  bloody_mary_shrimp:   {breeds:'Easy', fry_fate:'guarded', breed_note:'Same breeding behaviour as Cherry Shrimp. The deep translucent red colour requires culling lighter offspring to maintain line quality.', breed_cond:{ratio:'1M:3F'}},
  orange_rili_shrimp:   {breeds:'Easy', fry_fate:'guarded', breed_note:'Same breeding behaviour as Cherry Shrimp. The rili (clear band) pattern is heritable but variable — selective breeding needed to maintain it.', breed_cond:{ratio:'1M:3F'}},
  red_rili_shrimp:      {breeds:'Easy', fry_fate:'guarded', breed_note:'Same breeding behaviour as Cherry Shrimp. Rili pattern breeds partially true — cull solid-colour or heavily-spotted offspring to maintain the pattern.', breed_cond:{ratio:'1M:3F'}},
  blue_rili_shrimp:     {breeds:'Easy', fry_fate:'guarded', breed_note:'Same breeding behaviour as Cherry Shrimp. Blue rili pattern requires selective pairing to maintain the clear mid-band.', breed_cond:{ratio:'1M:3F'}},
  chocolate_shrimp:     {breeds:'Easy', fry_fate:'guarded', breed_note:'Same breeding behaviour as Cherry Shrimp. Very hardy and prolific. Colour breeds reliably true.', breed_cond:{ratio:'1M:3F'}},
  // ===== CARIDINA SHRIMP (TAIWAN BEE / TIGER) =====
  blue_bolt_shrimp:         {breeds:'Moderate', fry_fate:'guarded', breed_note:'Breeds like other Caridina — female carries eggs under abdomen. Requires very precise RO water. Colour breeds true with selective pairing.', breed_cond:{pmax:6.8,gmax:6}},
  black_king_kong_shrimp:   {breeds:'Moderate', fry_fate:'guarded', breed_note:'Breeds like other Caridina — female carries eggs. Grade and colour breed true with selective pairing. Precise RO water parameters needed.', breed_cond:{pmax:6.8,gmax:6}},
  shadow_panda_shrimp:      {breeds:'Moderate', fry_fate:'guarded', breed_note:'Breeds like other Caridina. Female carries eggs under abdomen. Pattern is heritable with selective breeding. Precise RO water needed.', breed_cond:{pmax:6.8,gmax:6}},
  pinto_shrimp:             {breeds:'Moderate', fry_fate:'guarded', breed_note:'Breeds like other Caridina. Female carries eggs. High-grade patterns require selective breeding. Precise RO water needed.', breed_cond:{pmax:6.8,gmax:6}},
  super_tiger_shrimp:       {breeds:'Moderate', fry_fate:'guarded', breed_note:'Breeds like Tiger Caridina — female carries eggs under abdomen. Requires soft slightly acidic water.', breed_cond:{pmax:7.2,gmax:8}},
  blue_tiger_shrimp:        {breeds:'Moderate', fry_fate:'guarded', breed_note:'Breeds like Tiger Caridina. Female carries eggs. Soft slightly acidic water needed. Colour breeds true with selective pairing.', breed_cond:{pmax:7.2,gmax:8}},
  orange_tiger_shrimp:      {breeds:'Moderate', fry_fate:'guarded', breed_note:'Breeds like Tiger Caridina. Female carries eggs under abdomen. Soft slightly acidic water needed.', breed_cond:{pmax:7.2,gmax:8}},
  red_fancy_tiger_shrimp:   {breeds:'Moderate', fry_fate:'guarded', breed_note:'Breeds like Tiger Caridina. Female carries eggs. Cross of crystal red and tiger lines — offspring can vary in pattern.', breed_cond:{pmax:7.2,gmax:8}},
  // ===== SHRIMP (SPECIALIST) =====
  vampire_shrimp:           {breeds:'Rare',     fry_fate:'eaten',   breed_note:'Larvae need brackish or marine water to survive — cannot complete their life cycle in a fully freshwater aquarium.'},
  whisker_shrimp:           {breeds:'Moderate', fry_fate:'eaten',   breed_note:'Can breed in freshwater. Female carries eggs under abdomen. More assertive than Neocaridina — keep in a species tank for successful fry raising.', breed_cond:{ratio:'1M:3F'}},
  babaulti_shrimp:          {breeds:'Moderate', fry_fate:'guarded', breed_note:'Breeds like Neocaridina in stable soft water. Female carries eggs under abdomen. Colony grows steadily.'},
  malawa_shrimp:            {breeds:'Moderate', fry_fate:'guarded', breed_note:'Breeds like Caridina in soft slightly acidic water. Female carries eggs under abdomen. Smaller colony growth than Neocaridina.'},
  sulawesi_cardinal_shrimp: {breeds:'Difficult',fry_fate:'guarded', breed_note:'Breeds in Sulawesi-specific warm alkaline conditions. Female carries eggs. Very slow colony growth — requires perfect water.', breed_cond:{tmin:82,pmin:7.5,gmin:6}},
  bamboo_shrimp:            {breeds:'Rare',     fry_fate:'eaten',   breed_note:'Larvae require brackish or marine water to survive — cannot complete their life cycle in a fully freshwater aquarium.'},
  // ===== TETRAS =====
  rummy_nose_tetra:    {breeds:'Moderate', fry_fate:'eaten', breed_note:'Egg scatterer. Requires very soft acidic water and a dedicated breeding tank. Fry eaten instantly in community tanks.', breed_cond:{pmax:6.5,gmax:4}},
  black_skirt_tetra:   {breeds:'Moderate', fry_fate:'eaten', breed_note:'Egg scatterer over plants or a spawning mop. Fry eaten in community tanks — use a separate breeding tank.'},
  serpae_tetra:        {breeds:'Moderate', fry_fate:'eaten', breed_note:'Egg scatterer. Spawns among plants or over a spawning mop. Fry eaten in community tanks.'},
  lemon_tetra:         {breeds:'Moderate', fry_fate:'eaten', breed_note:'Egg scatterer among fine plants. Breeds in soft slightly acidic water. Fry eaten in community tanks.', breed_cond:{pmax:7.0,gmax:12}},
  glowlight_tetra:     {breeds:'Moderate', fry_fate:'eaten', breed_note:'Egg scatterer among plants in dim soft water. Fry eaten in community tanks — dedicated breeding tank needed.', breed_cond:{pmax:7.0,gmax:8}},
  black_neon_tetra:    {breeds:'Moderate', fry_fate:'eaten', breed_note:'Egg scatterer. Easier to breed than neon tetra. Needs soft slightly acidic water. Fry eaten in community tanks.', breed_cond:{pmax:7.0,gmax:10}},
  pristella_tetra:     {breeds:'Moderate', fry_fate:'eaten', breed_note:'One of the easier tetras to breed. Egg scatterer — use a spawning mop. Fry eaten in community tanks.'},
  silvertip_tetra:     {breeds:'Moderate', fry_fate:'eaten', breed_note:'Egg scatterer. Breeds readily in cool slightly acidic water. Fry eaten in community tanks.', breed_cond:{tmax:76}},
  green_neon_tetra:    {breeds:'Rare',     fry_fate:'eaten', breed_note:'Even more demanding than neon tetra. Requires very soft warm acidic water. Not practical for most home setups.', breed_cond:{pmax:6.0,gmax:3}},
  black_phantom_tetra: {breeds:'Moderate', fry_fate:'eaten', breed_note:'Egg scatterer. Males display dark flowing fins during courtship. Fry eaten in community tanks.', breed_cond:{pmax:7.0}},
  red_phantom_tetra:   {breeds:'Moderate', fry_fate:'eaten', breed_note:'Same breeding behaviour as black phantom tetra. Egg scatterer in soft slightly acidic water. Fry eaten in community tanks.', breed_cond:{pmax:7.0}},
  flame_tetra:         {breeds:'Moderate', fry_fate:'eaten', breed_note:'One of the first tetras bred in captivity. Egg scatterer — use a spawning mop. Fry eaten in community tanks.'},
  head_tail_light_tetra:{breeds:'Moderate',fry_fate:'eaten', breed_note:'Egg scatterer. Breeds readily in soft slightly acidic water. Fry eaten in community tanks.', breed_cond:{pmax:7.0}},
  bleeding_heart_tetra:{breeds:'Moderate', fry_fate:'eaten', breed_note:'Egg scatterer. Males display with their flowing dorsal fin during courtship. Fry eaten in community tanks.', breed_cond:{pmax:7.0,gmax:12}},
  diamond_tetra:       {breeds:'Moderate', fry_fate:'eaten', breed_note:'Egg scatterer. Males develop flowing fins when in breeding condition. Fry eaten in community tanks.', breed_cond:{pmax:7.0}},
  false_rummy_nose:    {breeds:'Rare',     fry_fate:'eaten', breed_note:'Same difficult requirements as the true rummy nose tetra. Soft acidic water and a dedicated breeding tank needed.', breed_cond:{pmax:6.5,gmax:4}},
  penguin_tetra:       {breeds:'Moderate', fry_fate:'eaten', breed_note:'Egg scatterer. Breeds in soft slightly acidic water. Fry eaten in community tanks — use a spawning mop.', breed_cond:{pmax:7.5}},
  blue_tetra:          {breeds:'Moderate', fry_fate:'eaten', breed_note:'Egg scatterer. Breeds readily in soft water. Fry eaten in community tanks.'},
  // ===== RASBORAS (NANO) =====
  emerald_eye_rasbora:        {breeds:'Moderate', fry_fate:'hidden', breed_note:'Egg scatterer among fine plants. Needs soft acidic water. Fry are tiny — need infusoria as first food.', breed_cond:{pmax:6.8,gmax:6}},
  lambchop_rasbora:           {breeds:'Moderate', fry_fate:'hidden', breed_note:'Lays eggs on underside of broad-leaved plants — same behaviour as harlequin rasbora. Needs soft slightly acidic water.', breed_cond:{pmax:7.0,gmax:8}},
  hengeli_rasbora:            {breeds:'Moderate', fry_fate:'hidden', breed_note:'Lays eggs on underside of broad leaves like harlequin rasbora. Needs soft slightly acidic water.', breed_cond:{pmax:7.0,gmax:8}},
  phoenix_rasbora:            {breeds:'Moderate', fry_fate:'hidden', breed_note:'Egg scatterer among fine plants. Requires very soft acidic water. Fry are extremely tiny — need infusoria as first food.', breed_cond:{pmax:6.5,gmax:5}},
  mosquito_rasbora:           {breeds:'Moderate', fry_fate:'hidden', breed_note:'Egg scatterer among fine plants. Requires soft acidic water. Fry need infusoria — a species-only tank gives the best chance.', breed_cond:{pmax:7.0,gmax:8}},
  dwarf_rasbora:              {breeds:'Moderate', fry_fate:'hidden', breed_note:'Egg scatterer. Requires soft acidic water. Fry are small and need fine live foods.', breed_cond:{pmax:6.5,gmax:5}},
  exclamation_point_rasbora:  {breeds:'Rare',     fry_fate:'hidden', breed_note:'One of the most difficult rasboras to breed. Needs very soft blackwater conditions. Fry are microscopic and require infusoria.', breed_cond:{pmax:6.5,gmax:3}},
  scissortail_rasbora:        {breeds:'Moderate', fry_fate:'eaten',  breed_note:'Egg scatterer in soft slightly acidic water. Fry eaten in community tanks — use a spawning mop.', breed_cond:{pmax:7.0}},
  black_line_rasbora:         {breeds:'Moderate', fry_fate:'eaten',  breed_note:'Egg scatterer. Breeds in soft slightly acidic water. Fry eaten in community tanks.', breed_cond:{pmax:7.0}},
  // ===== PENCILFISH =====
  golden_pencilfish:          {breeds:'Moderate', fry_fate:'hidden', breed_note:'Egg depositor among plants. Fry tiny and need infusoria as first food — a species-only tank gives the best chance.'},
  dwarf_pencilfish:           {breeds:'Moderate', fry_fate:'hidden', breed_note:'Egg depositor among fine plants. Requires soft acidic water. Fry need infusoria — a species tank is best.', breed_cond:{pmax:6.5,gmax:6}},
  three_lined_pencilfish:     {breeds:'Moderate', fry_fate:'hidden', breed_note:'Egg depositor among plants. Soft acidic water needed. Fry tiny — raise separately on infusoria.', breed_cond:{pmax:7.0,gmax:8}},
  coral_red_pencilfish:       {breeds:'Moderate', fry_fate:'hidden', breed_note:'Egg depositor. Males compete intensely — keep more females and dense planting. Fry need infusoria.', breed_cond:{pmax:6.5,gmax:5}},
  hockeystick_pencilfish:     {breeds:'Moderate', fry_fate:'hidden', breed_note:'Egg depositor among plants. Fry tiny and need infusoria as first food — raise separately for best results.'},
  // ===== DANIOS / MICRO FISH =====
  giant_danio:         {breeds:'Easy',     fry_fate:'eaten',  breed_note:'Prolific egg scatterer. Very easy to breed — a cool water change triggers spawning. Fry eaten in community tanks — separate to raise.'},
  malabar_danio:       {breeds:'Easy',     fry_fate:'eaten',  breed_note:'Egg scatterer like zebra danio. Spawns readily after a cool water change. Fry eaten in community tanks.'},
  filament_barb:       {breeds:'Moderate', fry_fate:'eaten',  breed_note:'Egg scatterer. Males display the dorsal filament during courtship. Fry eaten in community tanks.'},
  tinfoil_barb:        {breeds:'Moderate', fry_fate:'eaten',  breed_note:'Egg scatterer. Very rarely bred in home aquariums — requires a very large setup. Fry eaten in community tanks.'},
  erythromicron_danio: {breeds:'Moderate', fry_fate:'hidden', breed_note:'Egg scatterer. Needs cooler harder alkaline water — opposite to most nano fish. Fry tiny and need fine live foods.', breed_cond:{tmax:72}},
  kubotai_microdevario:{breeds:'Rare',     fry_fate:'hidden', breed_note:'One of the tiniest aquarium fish — fry are microscopic. Soft acidic water needed. Breeding is very challenging.', breed_cond:{pmax:7.0}},
  // ===== BARBS (INDIAN) =====
  gelius_barb:         {breeds:'Moderate', fry_fate:'eaten', breed_note:'Egg scatterer among plants. Males develop golden shimmer during breeding. Fry eaten in community tanks.'},
  ticto_barb:          {breeds:'Moderate', fry_fate:'eaten', breed_note:'Egg scatterer. Males develop more intense spotting at breeding time. Fry eaten in community tanks.'},
  spottedsail_barb:    {breeds:'Moderate', fry_fate:'eaten', breed_note:'Egg scatterer among fine plants. Very small fry — easily eaten in community tanks.'},
  pool_barb:           {breeds:'Moderate', fry_fate:'eaten', breed_note:'Egg scatterer. Males develop red markings when in breeding condition. Fry eaten in community tanks.'},
  olive_barb:          {breeds:'Moderate', fry_fate:'eaten', breed_note:'Egg scatterer. Males develop more intense colouring during breeding. Fry eaten in community tanks.'},
  swamp_barb:          {breeds:'Moderate', fry_fate:'eaten', breed_note:'Egg scatterer. Similar to other Indian barbs in breeding behaviour. Fry eaten in community tanks.'},
  indian_flying_barb:  {breeds:'Moderate', fry_fate:'eaten', breed_note:'Surface egg scatterer. Spawns after rain simulation with a cool water change. Fry eaten in community tanks.'},
  roseline_shark:      {breeds:'Rare',     fry_fate:'eaten', breed_note:'Very rarely bred in home aquariums. Requires a large school, significant space, and specific water conditions. Breeding reports in captivity are uncommon.'},
  // ===== GOLDFISH =====
  goldfish:            {breeds:'Easy', fry_fate:'eaten', breed_note:'Prolific egg scatterer. Very easy to breed, especially in ponds. Spawns after a cool water change in spring. Fry eaten — separate to raise.', breed_cond:{tmax:66}},
  // ===== LOACHES =====
  kuhli_loach:              {breeds:'Rare',     fry_fate:'hidden', breed_note:'Very rarely breeds in captivity. Egg scatterer near plant roots. A cool water change can trigger spawning in a well-conditioned group.'},
  clown_loach:              {breeds:'Rare',     fry_fate:'hidden', breed_note:'Very rarely bred in home aquariums. Requires a large mature tank, seasonal cues, and specific conditioning. Fry practically never raised in captivity.'},
  yoyo_loach:               {breeds:'Rare',     fry_fate:'hidden', breed_note:'Very rarely bred in captivity. Likely requires seasonal and environmental cues not easily replicated in a home aquarium.'},
  hillstream_loach:         {breeds:'Rare',     fry_fate:'hidden', breed_note:'Occasionally breeds in captivity in well-oxygenated, high-flow tanks. Eggs deposited on glass or rocks. Fry are tiny.'},
  dwarf_chain_loach:        {breeds:'Rare',     fry_fate:'hidden', breed_note:'Very rarely bred in captivity. Warm water loach — no established home aquarium breeding method.'},
  zebra_loach:              {breeds:'Rare',     fry_fate:'hidden', breed_note:'Very rarely bred in captivity. Endemic Indian species. No reliable home aquarium breeding method reported.'},
  polka_dot_loach:          {breeds:'Rare',     fry_fate:'hidden', breed_note:'Very rarely bred in captivity. No established home aquarium breeding method.'},
  sun_loach:                {breeds:'Rare',     fry_fate:'hidden', breed_note:'Very rarely bred in captivity. No established breeding method for home aquariums.'},
  sewellia_loach:           {breeds:'Moderate', fry_fate:'hidden', breed_note:'Occasionally spawns in well-oxygenated, high-flow hillstream setups. Eggs deposited on rocks. Cool water needed.', breed_cond:{tmax:72}},
  gastromyzon_loach:        {breeds:'Moderate', fry_fate:'hidden', breed_note:'Occasionally breeds in high-flow, well-oxygenated hillstream setups. Eggs deposited on rocks. Cool water needed.', breed_cond:{tmax:72}},
  reticulated_hillstream_loach:{breeds:'Moderate',fry_fate:'hidden',breed_note:'Occasionally spawns in high-flow hillstream tanks. Eggs deposited on rocks or glass. Needs cool, well-oxygenated water.', breed_cond:{tmax:74}},
  reticulated_hillstream:   {breeds:'Moderate', fry_fate:'hidden', breed_note:'Occasionally spawns in high-flow hillstream tanks. Eggs deposited on rocks or glass. Needs cool, well-oxygenated water.', breed_cond:{tmax:74}},
  rosy_loach:               {breeds:'Moderate', fry_fate:'hidden', breed_note:'Egg scatterer among fine plants. Very small fry need infusoria. Breeding possible in a heavily planted nano tank.'},
  // ===== PLECOS =====
  bristlenose_pleco:         {breeds:'Easy',     fry_fate:'guarded', breed_note:'Male guards eggs in a cave. Female leaves after spawning — the male does all the work. Provide caves or PVC pipes.', breed_cond:{pair:true,ratio:'1M:1F'}},
  albino_bristlenose_pleco:  {breeds:'Easy',     fry_fate:'guarded', breed_note:'Same breeding behaviour as standard Bristlenose — male guards eggs in a cave. Provide caves or PVC pipes.', breed_cond:{pair:true,ratio:'1M:1F'}},
  longfin_bristlenose_pleco: {breeds:'Easy',     fry_fate:'guarded', breed_note:'Same breeding behaviour as standard Bristlenose. Male guards eggs in a cave. The extended fins are heritable.', breed_cond:{pair:true,ratio:'1M:1F'}},
  common_pleco:              {breeds:'Rare',     fry_fate:'guarded', breed_note:'Rarely breeds in captivity due to its large size (24 in). Males guard eggs in caves — requires a very large setup and specific conditioning.'},
  rubber_lip_pleco:          {breeds:'Moderate', fry_fate:'guarded', breed_note:'Cave spawner. Male guards eggs. Provide caves or PVC pipes in the tank.', breed_cond:{pair:true,ratio:'1M:1F'}},
  clown_pleco:               {breeds:'Moderate', fry_fate:'guarded', breed_note:'Cave spawner. Male guards eggs in a hollow piece of driftwood — driftwood is essential for breeding.', breed_cond:{pair:true,ratio:'1M:1F'}},
  parotocinclus:             {breeds:'Rare',     fry_fate:'hidden',  breed_note:'Very rarely bred in captivity. Similar to otocinclus — cool water change may trigger spawning. Dedicated tank needed.'},
  pitbull_pleco:             {breeds:'Moderate', fry_fate:'guarded', breed_note:'Cave spawner. Male guards eggs in a small cave or PVC pipe. Similar care to otocinclus during breeding.', breed_cond:{pair:true,ratio:'1M:1F'}},
  whiptail_catfish:          {breeds:'Moderate', fry_fate:'guarded', breed_note:'Male guards eggs on a flat surface or in a cave. Remove female after spawning to protect eggs.', breed_cond:{pair:true,ratio:'1M:1F'}},
  snowball_pleco:            {breeds:'Moderate', fry_fate:'guarded', breed_note:'Cave spawner. Male guards eggs. Requires soft acidic water for successful breeding.', breed_cond:{pmax:7.0,gmax:8,pair:true,ratio:'1M:1F'}},
  zebra_pleco:               {breeds:'Difficult',fry_fate:'guarded', breed_note:'Cave spawner but requires very warm water, high oxygenation, and specific conditioning. Among the most challenging plecos to breed.', breed_cond:{tmin:82,pair:true,ratio:'1M:1F'}},
  tiger_pleco:               {breeds:'Moderate', fry_fate:'guarded', breed_note:'Cave spawner. Male guards eggs in a hollow piece of driftwood. Provide adequate territory.', breed_cond:{pair:true,ratio:'1M:1F'}},
  gold_nugget_pleco:         {breeds:'Moderate', fry_fate:'guarded', breed_note:'Cave spawner. Male guards eggs. Requires soft slightly acidic water and conditioning with live foods.', breed_cond:{pmax:6.8,pair:true,ratio:'1M:1F'}},
  blue_phantom_pleco:        {breeds:'Moderate', fry_fate:'guarded', breed_note:'Cave spawner. Male guards eggs. Needs soft acidic water and high flow to trigger spawning.', breed_cond:{pmax:6.8,pair:true,ratio:'1M:1F'}},
  green_phantom_pleco:       {breeds:'Moderate', fry_fate:'guarded', breed_note:'Cave spawner. Male guards eggs. Needs soft acidic water and strong flow.', breed_cond:{pmax:6.8,pair:true,ratio:'1M:1F'}},
  blue_eyed_pleco:           {breeds:'Rare',     fry_fate:'guarded', breed_note:'Cave spawner but rarely bred in captivity. Requires very specific cool, well-oxygenated water and extremely clean conditions.', breed_cond:{tmax:72}},
  chocolate_pleco:           {breeds:'Moderate', fry_fate:'guarded', breed_note:'Cave spawner. Male guards eggs. Provide PVC pipes or caves in the tank.', breed_cond:{pair:true,ratio:'1M:1F'}},
  spotted_pleco:             {breeds:'Moderate', fry_fate:'guarded', breed_note:'Cave spawner. Male guards eggs in a hollow or cave. Provide adequate hiding spots.', breed_cond:{pair:true,ratio:'1M:1F'}},
  sailfin_pleco:             {breeds:'Rare',     fry_fate:'guarded', breed_note:'Cave spawner but requires a very large tank (150g+) and deep conditioning. Rarely bred in home aquariums due to size requirements.'},
  royal_pleco:               {breeds:'Rare',     fry_fate:'guarded', breed_note:'Cave spawner but very rarely bred in captivity. Requires enormous space — male guards eggs in a driftwood burrow.'},
  // ===== CATFISH / ALGAE EATERS =====
  siamese_algae_eater: {breeds:'Rare',     fry_fate:'hidden', breed_note:'Very rarely bred in captivity. Difficult to sex and no reliable conditioning method is known for home aquariums.'},
  flying_fox:          {breeds:'Rare',     fry_fate:'hidden', breed_note:'Very rarely bred in captivity. No established method for home aquarium breeding.'},
  chinese_algae_eater: {breeds:'Rare',     fry_fate:'hidden', breed_note:'Very rarely bred in captivity. Aggressive nature makes pairing difficult. No established home aquarium breeding method.'},
  florida_flagfish:    {breeds:'Moderate', fry_fate:'guarded', breed_note:'Male guards eggs and fans them. Can be aggressive during spawning — remove female after egg deposition.', breed_cond:{pair:true,ratio:'1M:1F'}},
  red_tail_shark:      {breeds:'Rare',     fry_fate:'hidden', breed_note:'Very rarely bred in home aquariums. Highly territorial nature makes pairing extremely difficult.'},
  solar_catfish:       {breeds:'Rare',     fry_fate:'hidden', breed_note:'Very rarely bred in captivity. Large ambush predator — breeding requires a large dedicated setup.'},
  striped_dwarf_catfish:{breeds:'Moderate',fry_fate:'hidden', breed_note:'Nocturnal catfish that spawns under flat surfaces. Male guards eggs briefly. Rarely bred intentionally.'},
  tengara_catfish:     {breeds:'Moderate', fry_fate:'hidden', breed_note:'Nocturnal catfish. Spawning in captivity rarely reported. Similar to other Mystus catfish in behaviour.'},
  garra:               {breeds:'Rare',     fry_fate:'hidden', breed_note:'Very rarely bred in captivity. Stream fish that likely requires specific flow and seasonal triggers not easily replicated.'},
  indian_glass_fish:   {breeds:'Moderate', fry_fate:'hidden', breed_note:'Egg scatterer among fine plants. Fry are tiny and need infusoria. Keep in a species tank for best success.', breed_cond:{pmax:7.5}},
  asian_stone_catfish: {breeds:'Moderate', fry_fate:'hidden', breed_note:'Occasionally breeds in cool well-oxygenated water. Very small fry need infusoria. Cool water trigger needed.', breed_cond:{tmax:72}},
  twig_catfish:        {breeds:'Rare',     fry_fate:'hidden', breed_note:'Very rarely bred in captivity. Delicate fish that requires pristine water quality and established algae growth just to survive.'},
  // ===== GOURAMIS =====
  chocolate_gourami:   {breeds:'Difficult',fry_fate:'guarded', breed_note:'Mouthbrooder — female holds eggs in her mouth. Requires very demanding blackwater conditions. Expert level only.', breed_cond:{pmax:6.0,gmax:4,pair:true,ratio:'1M:1F'}},
  // ===== LEAFFISH / SNAKEHEADS =====
  gangetic_leaffish:   {breeds:'Rare',     fry_fate:'guarded', breed_note:'Ambush predator. Rarely bred in captivity. Requires a species tank and conditioning on live food.', breed_cond:{pair:true,ratio:'1M:1F'}},
  banded_leaffish:     {breeds:'Rare',     fry_fate:'guarded', breed_note:'Rarely bred in captivity. Requires a species tank, live food conditioning, and a bonded pair.', breed_cond:{pair:true,ratio:'1M:1F'}},
  gold_spot_snakehead: {breeds:'Rare',     fry_fate:'guarded', breed_note:'Rarely bred in captivity. Needs a large species tank. Pair builds a surface nest and guards eggs together.', breed_cond:{pair:true,ratio:'1M:1F'}},
  brown_snakehead:     {breeds:'Moderate', fry_fate:'guarded', breed_note:'Pair spawns near the surface. Male guards egg mass. Remove female in small tanks after spawning.', breed_cond:{pair:true,ratio:'1M:1F'}},
  // ===== RAINBOWFISH (NANO) / LAMPEYE / HATCHETFISH =====
  threadfin_rainbow:   {breeds:'Moderate', fry_fate:'hidden', breed_note:'Egg scatterer among fine plants. Very slow and delicate fish — best in a species-only tank. Fry need infusoria.'},
  forktail_blue_eye:   {breeds:'Moderate', fry_fate:'hidden', breed_note:'Egg scatterer among plants. Needs harder, more alkaline water than most nano fish. Keep more females to reduce male competition.', breed_cond:{pair:true,ratio:'1M:2F'}},
  norman_lampeye:      {breeds:'Moderate', fry_fate:'hidden', breed_note:'Egg depositor — eggs are attached to plant stems and roots. Fry are tiny and need infusoria as first food.'},
  marble_hatchetfish:  {breeds:'Rare',     fry_fate:'hidden', breed_note:'Rarely bred in captivity. Needs very specific soft acidic water and a tightly sealed setup. Surface egg scatterer.', breed_cond:{pmax:7.0,gmax:6}},
  silver_hatchetfish:  {breeds:'Rare',     fry_fate:'hidden', breed_note:'Rarely bred in captivity. Requires soft acidic water and a tight-sealed tank. Surface egg scatterer.', breed_cond:{pmax:7.0,gmax:6}},
  // ===== KILLIFISH =====
  clown_killifish:     {breeds:'Moderate', fry_fate:'hidden', breed_note:'Egg depositor — male and female hang side by side under floating plants, depositing eggs one at a time. Eggs hatch in 10-14 days. Fry need infusoria.', breed_cond:{pair:true,ratio:'1M:2F'}},
  gardneri_killifish:  {breeds:'Moderate', fry_fate:'hidden', breed_note:'Annual killifish. Lays eggs in peat moss or fine substrate. Eggs can be semi-dried and stored to simulate the dry season — rewet to trigger hatching.', breed_cond:{pair:true,ratio:'1M:2F'}},
  american_flagfish:   {breeds:'Moderate', fry_fate:'guarded', breed_note:'Male guards eggs and fans them. Can be aggressive during spawning — remove female after egg deposition. Eggs hatch in 6-10 days.', breed_cond:{pair:true,ratio:'1M:1F'}},
  // ===== SPECIALIST LIVEBEARERS =====
  halfbeak:            {breeds:'Easy', fry_fate:'eaten', breed_note:'Livebearer — drops live fry. Very small fry, often eaten in community tanks. Keep more females to reduce male harassment.', breed_cond:{pair:true,ratio:'1M:3F'}},
  wrestling_halfbeak:  {breeds:'Easy', fry_fate:'eaten', breed_note:'Livebearer. Males spar using their extended lower jaws during courtship. Drops live fry — eaten in community tanks.', breed_cond:{pair:true,ratio:'1M:3F'}},
  gambusia:            {breeds:'Easy', fry_fate:'eaten', breed_note:'Very prolific livebearer — drops live fry every 3-4 weeks. Fry eaten in community tanks. Extremely hardy breeders.', breed_cond:{pair:true,ratio:'1M:3F'}},
  limia:               {breeds:'Easy', fry_fate:'eaten', breed_note:'Livebearer — same general behaviour as mollies. Drops live fry. Fry eaten in community tanks unless removed.', breed_cond:{pair:true,ratio:'1M:3F'}},
  xenotoca_eiseni:     {breeds:'Easy', fry_fate:'eaten', breed_note:'Goodeid livebearer — drops fully-formed live fry with a small umbilical scar. Fry are larger than typical livebearers. Very easy to breed.', breed_cond:{pair:true,ratio:'1M:2F'}},
  pike_livebearer:     {breeds:'Easy', fry_fate:'eaten', breed_note:'Livebearer but rarely bred intentionally — a predator that eats its own fry. Fry are large compared to other livebearers. Keep separately to raise.', breed_cond:{pair:true,ratio:'1M:1F'}},
  // ===== SALTWATER (NOTABLE BREEDERS) =====
  black_ocellaris_clownfish: {breeds:'Easy', fry_fate:'guarded', breed_note:'Same breeding behaviour as Ocellaris Clownfish. Egg depositor on flat surfaces near anemone. Male fans and guards eggs.', breed_cond:{pair:true,ratio:'1M:1F'}},
  tomato_clownfish:          {breeds:'Easy', fry_fate:'guarded', breed_note:'Same breeding behaviour as Ocellaris Clownfish. Egg depositor near anemone. Male fans and guards eggs. Slightly more aggressive during breeding.', breed_cond:{pair:true,ratio:'1M:1F'}},
  cinnamon_clownfish:        {breeds:'Easy', fry_fate:'guarded', breed_note:'Same breeding behaviour as Ocellaris Clownfish. Egg depositor near anemone. Male fans and guards eggs.', breed_cond:{pair:true,ratio:'1M:1F'}},
  pajama_cardinalfish:       {breeds:'Moderate', fry_fate:'guarded', breed_note:'Mouthbrooder — male broods eggs in his mouth for 20-25 days. Can spawn in home reef tanks. Provide a calm, low-flow breeding area.', breed_cond:{pair:true,ratio:'1M:1F'}},
  threadfin_cardinalfish:    {breeds:'Moderate', fry_fate:'guarded', breed_note:'Mouthbrooder like bangaii cardinalfish. Male broods eggs in his mouth. Can spawn in home reef tanks.', breed_cond:{pair:true,ratio:'1M:1F'}},
  spotted_cardinalfish:      {breeds:'Moderate', fry_fate:'guarded', breed_note:'Mouthbrooder. Male broods eggs in his mouth after spawning. Can be bred in home reef tanks with a bonded pair.', breed_cond:{pair:true,ratio:'1M:1F'}},
  strawberry_dottyback:      {breeds:'Moderate', fry_fate:'guarded', breed_note:'Same breeding behaviour as Orchid Dottyback — egg depositor in caves. Male guards eggs. Can change sex if needed. Captive-bred stock available.'},
  splendid_dottyback:        {breeds:'Moderate', fry_fate:'guarded', breed_note:'Same breeding behaviour as Orchid Dottyback — egg depositor in caves. Male guards eggs. Can change sex if needed. Captive-bred stock available.'},
  royal_dottyback:           {breeds:'Moderate', fry_fate:'guarded', breed_note:'Same breeding behaviour as Orchid Dottyback — egg depositor in caves. Male guards eggs. Can change sex if needed. Captive-bred stock available.'},
  neon_goby:                 {breeds:'Easy', fry_fate:'guarded', breed_note:'One of the easiest marine fish to breed. Egg depositor on flat surfaces. Male guards eggs. Fry need rotifers and copepods. Captive-bred neon gobies are common.', breed_cond:{pair:true,ratio:'1M:1F'}},
  seahorse:                  {breeds:'Moderate', fry_fate:'guarded', breed_note:'Male carries eggs in a brood pouch and gives birth to fully-formed young. Needs a bonded pair. Best bred in a dedicated species tank with frozen mysis shrimp.', breed_cond:{pair:true,ratio:'1M:1F'}},
  pipefish:                  {breeds:'Moderate', fry_fate:'guarded', breed_note:'Like seahorse — male broods eggs in a ventral pouch. Needs a bonded pair in a dedicated species tank. Fry need live copepods.', breed_cond:{pair:true,ratio:'1M:1F'}},
  chalk_bass:                {breeds:'Moderate', fry_fate:'eaten', breed_note:'Synchronous hermaphrodite — any two individuals can pair and take turns acting as male and female. Egg scatterer. Can be bred in a dedicated tank with two fish.'},
  assessor_basslet:          {breeds:'Moderate', fry_fate:'guarded', breed_note:'Synchronous hermaphrodite — any two individuals can pair and take turns acting as male and female. Mouthbrooder. Can be bred in a small dedicated tank.'},
};
Object.keys(SP_BREEDS).forEach(function(k){ if(SP[k]) Object.assign(SP[k], SP_BREEDS[k]); });
Object.keys(SP_BREEDS).forEach(function(k){ if(SP_SALT[k]) Object.assign(SP_SALT[k], SP_BREEDS[k]); });

// Species that definitively cannot breed in freshwater — shown explicitly in Breeding column
['nerite_snail','zebra_nerite','horned_nerite','red_racer_nerite','winged_nerite'].forEach(function(k){
  if(SP[k]) Object.assign(SP[k], {breeds:false, breed_note:'Cannot breed in freshwater — larvae require brackish or marine water.'});
});

// Species that eat invertebrates (shrimp/snails) — catches pairs not covered by explicit incompat entries
['oscar','convict_cichlid','firemouth_cichlid','african_cichlid','peacock_cichlid','angelfish','discus','dwarf_puffer','indian_puffer','clown_loach','yoyo_loach','betta','blue_gourami'].forEach(function(k){ if(SP[k]) SP[k].eats_inv=true; });

// ===== PLANT DATABASE (20 species) =====
var PL = {
  // ── Anubias ──
  anubias:               {group:'Anubias',            name:'Anubias (Generic)',         tmin:60,tmax:84,light:'Low',   co2:false,diff:'Easy',nitrate_abs:'low',    note:'Attach to hardscape. Burying rhizome causes rot.'},
  anubias_barteri:       {group:'Anubias',            name:'Anubias Barteri',           tmin:60,tmax:84,light:'Low',   co2:false,diff:'Easy',nitrate_abs:'low',    note:'Large oval leaves. Robust and undemanding. Attach to hardscape.'},
  anubias_nana:          {group:'Anubias',            name:'Anubias Nana',              tmin:60,tmax:84,light:'Low',   co2:false,diff:'Easy',nitrate_abs:'low',    note:'Most popular Anubias. Compact and very hardy. Great for midground.'},
  anubias_nana_petite:   {group:'Anubias',            name:'Anubias Nana Petite',       tmin:60,tmax:84,light:'Low',   co2:false,diff:'Easy',nitrate_abs:'low',    note:'Tiny variant of Nana. Ideal for nano tanks and small driftwood.'},
  anubias_coffeefolia:   {group:'Anubias',            name:'Anubias Coffeefolia',       tmin:60,tmax:84,light:'Low',   co2:false,diff:'Easy',nitrate_abs:'low',    note:'Deeply ridged dark leaves with brown new growth. Striking midground.'},
  anubias_congensis:     {group:'Anubias',            name:'Anubias Congensis',         tmin:62,tmax:84,light:'Low',   co2:false,diff:'Easy',nitrate_abs:'low',    note:'Long narrow leaves. Less common but very hardy.'},
  // ── Bucephalandra ──
  bucephalandra:         {group:'Bucephalandra',      name:'Bucephalandra',             tmin:68,tmax:86,light:'Low',   co2:false,diff:'Easy',nitrate_abs:'low',    note:'Many color variants. Attach to hardscape. Slow grower.'},
  // ── Cryptocoryne ──
  cryptocoryne:          {group:'Cryptocoryne',       name:'Cryptocoryne (Generic)',    tmin:68,tmax:82,light:'Low',   co2:false,diff:'Easy',    note:'Melts when moved. Will recover within weeks.'},
  crypt_wendtii:         {group:'Cryptocoryne',       name:'Crypt. Wendtii',            tmin:68,tmax:82,light:'Low',   co2:false,diff:'Easy',    note:'Most common Crypt. Comes in green and bronze. Very adaptable.'},
  crypt_parva:           {group:'Cryptocoryne',       name:'Crypt. Parva',              tmin:68,tmax:82,light:'Low',   co2:false,diff:'Medium',  note:'Smallest Crypt. Very slow grower. Excellent foreground plant.'},
  crypt_balansae:        {group:'Cryptocoryne',       name:'Crypt. Balansae',           tmin:68,tmax:82,light:'Low',   co2:false,diff:'Easy',    note:'Tall plant with long ruffled leaves. Good background plant.'},
  crypt_spiralis:        {group:'Cryptocoryne',       name:'Crypt. Spiralis',           tmin:68,tmax:82,light:'Low',   co2:false,diff:'Easy',    note:'Narrow spiraling leaves. Tall background plant.'},
  crypt_lucens:          {group:'Cryptocoryne',       name:'Crypt. Lucens',             tmin:68,tmax:82,light:'Low',   co2:false,diff:'Easy',    note:'Compact and sturdy. Green leaves with reddish undersides.'},
  crypt_undulata:        {group:'Cryptocoryne',       name:'Crypt. Undulata',           tmin:68,tmax:82,light:'Low',   co2:false,diff:'Easy',    note:'Wavy-edged leaves. Reddish-brown tone in lower light.'},
  // ── Swords & Rosettes ──
  amazon_sword:          {group:'Swords & Rosettes',  name:'Amazon Sword',              tmin:60,tmax:82,light:'Medium',co2:false,diff:'Easy',    note:'Classic background plant. Heavy root feeder — use root tabs.'},
  echinodorus_parviflorus:{group:'Swords & Rosettes', name:'Black Amazon Sword',        tmin:60,tmax:82,light:'Medium',co2:false,diff:'Easy',    note:'Darker and more compact than the standard Amazon Sword.'},
  echinodorus_osiris:    {group:'Swords & Rosettes',  name:'Melon Sword',               tmin:60,tmax:82,light:'Medium',co2:false,diff:'Easy',    note:'Large reddish-brown leaves. Statement background plant. Root feeder.'},
  dwarf_lily:            {group:'Swords & Rosettes',  name:'Dwarf Lily',                tmin:68,tmax:82,light:'Medium',co2:false,diff:'Medium',  note:'Grows from a bulb. Produces broad lily-pad leaves above water.'},
  vallisneria:           {group:'Swords & Rosettes',  name:'Vallisneria',               tmin:60,tmax:86,light:'Medium',co2:false,diff:'Easy',nitrate_abs:'high',    note:'Spreads via runners. Tall grass-like background plant.'},
  vallisneria_nana:      {group:'Swords & Rosettes',  name:'Vallisneria Nana',          tmin:60,tmax:86,light:'Medium',co2:false,diff:'Easy',nitrate_abs:'high',    note:'Shorter and narrower than standard Val. Good for medium tanks.'},
  sagittaria_subulata:   {group:'Swords & Rosettes',  name:'Sagittaria Subulata',       tmin:60,tmax:82,light:'Medium',co2:false,diff:'Easy',    note:'Grass-like spreader. Easy alternative to dwarf hairgrass.'},
  blyxa_japonica:        {group:'Swords & Rosettes',  name:'Blyxa Japonica',            tmin:68,tmax:82,light:'Medium',co2:false,diff:'Medium',  note:'Grass-like rosette with a reddish hue. Benefits from CO2.'},
  // ── Java Fern ──
  java_fern:             {group:'Java Fern',          name:'Java Fern',                 tmin:60,tmax:82,light:'Low',   co2:false,diff:'Easy',nitrate_abs:'low',    note:'Tie to driftwood or hardscape. Never bury the rhizome.'},
  java_fern_narrow:      {group:'Java Fern',          name:'Java Fern Narrow Leaf',     tmin:60,tmax:82,light:'Low',   co2:false,diff:'Easy',nitrate_abs:'low',    note:'Slender leaves. Same care as standard Java Fern.'},
  java_fern_windelov:    {group:'Java Fern',          name:'Java Fern Windelov',        tmin:60,tmax:82,light:'Low',   co2:false,diff:'Easy',nitrate_abs:'low',    note:'Lacy trident-tipped leaves. Stunning attached to hardscape.'},
  java_fern_trident:     {group:'Java Fern',          name:'Java Fern Trident',         tmin:60,tmax:82,light:'Low',   co2:false,diff:'Easy',nitrate_abs:'low',    note:'Deeply lobed finger-like leaves. Less common but very easy.'},
  bolbitis_heudelotii:   {group:'Java Fern',          name:'Bolbitis (African Fern)',   tmin:68,tmax:80,light:'Medium',co2:false,diff:'Medium',nitrate_abs:'low',  note:'Delicate translucent green leaves. Attach to hardscape. Needs water flow.'},
  // ── Mosses ──
  java_moss:             {group:'Mosses',             name:'Java Moss',                 tmin:60,tmax:82,light:'Low',   co2:false,diff:'Easy',nitrate_abs:'low',    note:'Great for shrimp and fry cover. Attach to surfaces.'},
  christmas_moss:        {group:'Mosses',             name:'Christmas Moss',            tmin:65,tmax:79,light:'Low',   co2:false,diff:'Easy',nitrate_abs:'low',    note:'Triangular branching resembles fir branches. Attach to hardscape.'},
  flame_moss:            {group:'Mosses',             name:'Flame Moss',                tmin:65,tmax:82,light:'Low',   co2:false,diff:'Easy',nitrate_abs:'low',    note:'Distinctive upward-twisting growth pattern. Very unique look.'},
  riccia_fluitans:       {group:'Mosses',             name:'Riccia (Crystalwort)',      tmin:65,tmax:82,light:'High',  co2:true, diff:'Medium',nitrate_abs:'low',  note:'Dense bright-green mat. Needs high light and CO2 to stay submerged.'},
  // ── Floating ──
  duckweed:              {group:'Floating',           name:'Duckweed',                  tmin:60,tmax:86,light:'Low',   co2:false,diff:'Easy',nitrate_abs:'very_high',    note:'Tiny floating plant. Spreads extremely fast — hard to remove.'},
  frogbit:               {group:'Floating',           name:'Frogbit',                   tmin:60,tmax:78,light:'Medium',co2:false,diff:'Easy',nitrate_abs:'very_high',    note:'Floating plant with round leaves. Provides shade and surface cover.'},
  salvinia:              {group:'Floating',           name:'Salvinia',                  tmin:64,tmax:82,light:'Medium',co2:false,diff:'Easy',nitrate_abs:'very_high',    note:'Small floating fern. Fast grower and excellent nitrate absorber.'},
  water_sprite:          {group:'Floating',           name:'Water Sprite',              tmin:60,tmax:87,light:'Medium',co2:false,diff:'Easy',nitrate_abs:'very_high',    note:'Can float or be planted in substrate. Trim regularly.'},
  water_lettuce:         {group:'Floating',           name:'Water Lettuce',             tmin:68,tmax:86,light:'High',  co2:false,diff:'Easy',nitrate_abs:'high',    note:'Large floating rosette. Needs strong light and high humidity.'},
  // ── Stem Plants ──
  bacopa:                {group:'Stem Plants',        name:'Bacopa Caroliniana',        tmin:68,tmax:82,light:'Medium',co2:false,diff:'Easy',nitrate_abs:'high',    note:'Round leaves on upright stems. Slightly acidic water preferred.'},
  bacopa_monnieri:       {group:'Stem Plants',        name:'Bacopa Monnieri',           tmin:64,tmax:86,light:'Medium',co2:false,diff:'Easy',nitrate_abs:'high',    note:'Smaller leaves than caroliniana. Tolerates harder water well.'},
  hornwort:              {group:'Stem Plants',        name:'Hornwort',                  tmin:59,tmax:86,light:'Medium',co2:false,diff:'Easy',nitrate_abs:'very_high',    note:'Very fast grower. Great natural nitrate filter.'},
  moneywort:             {group:'Stem Plants',        name:'Moneywort',                 tmin:60,tmax:82,light:'Medium',co2:false,diff:'Easy',    note:'Round leaves on stems. Can also grow emersed above water.'},
  pennywort:             {group:'Stem Plants',        name:'Pennywort',                 tmin:68,tmax:82,light:'Medium',co2:false,diff:'Easy',nitrate_abs:'high',    note:'Fast growing trailing stems. Easy for beginners.'},
  water_wisteria:        {group:'Stem Plants',        name:'Water Wisteria',            tmin:60,tmax:86,light:'Medium',co2:false,diff:'Easy',nitrate_abs:'high',    note:'Fast grower with delicate lacy leaves. Trim regularly.'},
  hygrophila_corymbosa:  {group:'Stem Plants',        name:'Giant Hygro',               tmin:64,tmax:86,light:'Medium',co2:false,diff:'Easy',nitrate_abs:'high',    note:'Large leaves on tall stems. One of the most undemanding backgrounds.'},
  hygrophila_polysperma: {group:'Stem Plants',        name:'Sunset Hygro',              tmin:64,tmax:86,light:'Medium',co2:false,diff:'Easy',nitrate_abs:'high',    note:'Pinkish-orange tips under good light. One of the easiest stem plants.'},
  limnophila_sessiliflora:{group:'Stem Plants',       name:'Ambulia',                   tmin:64,tmax:82,light:'Medium',co2:false,diff:'Easy',nitrate_abs:'high',    note:'Fine feathery whorled leaves. Fast grower. Good beginner plant.'},
  cabomba:               {group:'Stem Plants',        name:'Cabomba',                   tmin:64,tmax:82,light:'Medium',co2:false,diff:'Medium',  note:'Fan-shaped whorled leaves. Needs good light and soft water.'},
  najas_guadalupensis:   {group:'Stem Plants',        name:'Guppy Grass',               tmin:60,tmax:82,light:'Low',   co2:false,diff:'Easy',nitrate_abs:'very_high',    note:'Extremely fast grower. Excellent breeding cover and nitrate sink.'},
  hemianthus_micranthemoides:{group:'Stem Plants',   name:'Pearl Weed',                tmin:68,tmax:82,light:'Medium',co2:false,diff:'Easy',nitrate_abs:'low',    note:'Tiny round leaves. Can carpet low or grow upright as a stem plant.'},
  ludwigia:              {group:'Stem Plants',        name:'Ludwigia Repens',           tmin:68,tmax:82,light:'High',  co2:true, diff:'Medium',  note:'Red/orange color intensifies with high light and CO2.'},
  ludwigia_arcuata:      {group:'Stem Plants',        name:'Ludwigia Arcuata',          tmin:68,tmax:82,light:'High',  co2:true, diff:'Medium',  note:'Needle-like leaves. Vibrant orange-red with CO2 and high light.'},
  ludwigia_super_red:    {group:'Stem Plants',        name:'Ludwigia Super Red',        tmin:68,tmax:82,light:'High',  co2:true, diff:'Medium',  note:'Deep blood-red color when conditions are ideal. Very striking.'},
  rotala:                {group:'Stem Plants',        name:'Rotala Rotundifolia',       tmin:72,tmax:82,light:'High',  co2:true, diff:'Medium',  note:'Pink stems develop best color with CO2 and high light.'},
  rotala_macrandra:      {group:'Stem Plants',        name:'Rotala Macrandra',          tmin:72,tmax:82,light:'High',  co2:true, diff:'Advanced',note:'Very demanding red plant. Requires CO2, high light, and soft water.'},
  rotala_wallichii:      {group:'Stem Plants',        name:'Rotala Wallichii',          tmin:72,tmax:80,light:'High',  co2:true, diff:'Medium',  note:'Feathery pink stems. Delicate looking but very beautiful.'},
  alternanthera_reineckii:{group:'Stem Plants',       name:'Alternanthera Reineckii',   tmin:72,tmax:82,light:'High',  co2:true, diff:'Medium',  note:'Striking pink-red leaves. Needs strong light and CO2 for best color.'},
  myriophyllum_tuberculatum:{group:'Stem Plants',     name:'Red Milfoil',               tmin:65,tmax:80,light:'High',  co2:true, diff:'Advanced',note:'Fine-textured red stems. Very demanding — needs CO2, high light, soft water.'},
  // ── Foreground & Carpet ──
  dwarf_hairgrass:       {group:'Foreground & Carpet',name:'Dwarf Hairgrass',           tmin:60,tmax:80,light:'Medium',co2:false,diff:'Medium',nitrate_abs:'low',  note:'Classic carpet plant. Slow to spread without CO2.'},
  eleocharis_acicularis: {group:'Foreground & Carpet',name:'Micro Hairgrass',           tmin:60,tmax:80,light:'Medium',co2:false,diff:'Medium',nitrate_abs:'low',  note:'Finer and shorter than dwarf hairgrass. Dense low carpet.'},
  staurogyne_repens:     {group:'Foreground & Carpet',name:'Staurogyne Repens',         tmin:68,tmax:82,light:'Medium',co2:false,diff:'Easy',nitrate_abs:'low',    note:'Compact bushy foreground. Very undemanding for a carpet plant.'},
  marsilea_hirsuta:      {group:'Foreground & Carpet',name:'Marsilea Hirsuta',          tmin:64,tmax:82,light:'Medium',co2:false,diff:'Easy',nitrate_abs:'low',    note:'Four-leaf clover appearance. Easy low carpet without CO2.'},
  monte_carlo:           {group:'Foreground & Carpet',name:'Monte Carlo',               tmin:68,tmax:82,light:'Medium',co2:true, diff:'Medium',nitrate_abs:'low',  note:'Dense carpet. CO2 greatly accelerates spreading.'},
  hemianthus_callitrichoides:{group:'Foreground & Carpet',name:'HC Cuba',               tmin:68,tmax:78,light:'High',  co2:true, diff:'Advanced',nitrate_abs:'low',  note:'Demanding mini carpet. Needs high light, CO2, and soft water.'},
  pogostemon_helferi:    {group:'Foreground & Carpet',name:'Pogostemon Helferi (Downoi)',tmin:68,tmax:82,light:'Medium',co2:false,diff:'Medium',nitrate_abs:'low',  note:'Unique star-shaped leaves forming low dense clusters.'},
  // ── Riparian / Emersed ──
  pothos:       {group:'Riparian / Emersed', name:'Pothos (Money Plant)', tmin:60,tmax:86,light:'Low',   co2:false,diff:'Easy',nitrate_abs:'very_high',    note:'Grow with roots in the water, foliage above the tank. Excellent nitrate sink.'},
  spider_plant: {group:'Riparian / Emersed', name:'Spider Plant',         tmin:60,tmax:82,light:'Low',   co2:false,diff:'Easy',nitrate_abs:'very_high',    note:'Grow emersed with roots trailing in the tank. Fast nitrate uptake.'},
  lucky_bamboo:     {group:'Riparian / Emersed', name:'Lucky Bamboo',         tmin:60,tmax:86,light:'Low',   co2:false,diff:'Easy',nitrate_abs:'medium',       note:'Sold at most gift shops and stationery stores in India. Stand stems in water — no soil needed.'},
  peace_lily:       {group:'Riparian / Emersed', name:'Peace Lily',            tmin:60,tmax:85,light:'Low',   co2:false,diff:'Easy',nitrate_abs:'high',         note:'Common houseplant in India. Set the pot above the tank with roots dangling into the water.'},
  sweet_potato_vine:{group:'Riparian / Emersed', name:'Sweet Potato Vine',     tmin:65,tmax:88,light:'Medium',co2:false,diff:'Easy',nitrate_abs:'very_high',    note:'A kitchen sweet potato sprouted in water. Very fast grower with dense fibrous roots — one of the best nitrate absorbers.'},
  philodendron:     {group:'Riparian / Emersed', name:'Philodendron',           tmin:60,tmax:86,light:'Low',   co2:false,diff:'Easy',nitrate_abs:'medium',       note:'Common houseplant. Trail a stem cutting with roots over the tank edge into the water.'},
  aglaonema:        {group:'Riparian / Emersed', name:'Aglaonema (Chinese Evergreen)',tmin:60,tmax:85,light:'Low',co2:false,diff:'Easy',nitrate_abs:'low',   note:'Very popular office plant in India. Slow growing but extremely tolerant. Suspend roots in the tank.'},
  coleus:           {group:'Riparian / Emersed', name:'Coleus',                 tmin:65,tmax:88,light:'Medium',co2:false,diff:'Easy',nitrate_abs:'high',         note:'Very common in Indian gardens. Colourful foliage. Fast grower — roots take hold in water quickly.'},
  wandering_jew:    {group:'Riparian / Emersed', name:'Wandering Jew (Tradescantia)',tmin:60,tmax:86,light:'Medium',co2:false,diff:'Easy',nitrate_abs:'very_high', note:'Extremely common in Indian gardens. Grows very fast. Trail cuttings with roots directly into the tank.'},
  // ── Anubias (additional) ──
  anubias_lanceolata:      {group:'Anubias',           name:'Anubias Lanceolata',           tmin:60,tmax:84,light:'Low',   co2:false,diff:'Easy',  nitrate_abs:'low',      note:'Long lance-shaped leaves. More elegant than barteri. Attach to hardscape — never bury the rhizome.'},
  anubias_hastifolia:      {group:'Anubias',           name:'Anubias Hastifolia',           tmin:60,tmax:84,light:'Low',   co2:false,diff:'Easy',  nitrate_abs:'low',      note:'Very large leaves — one of the tallest anubias. Attach to a large piece of driftwood.'},
  // ── Bucephalandra (additional) ──
  bucephalandra_kedagang:  {group:'Bucephalandra',     name:'Bucephalandra Kedagang',       tmin:68,tmax:82,light:'Low',   co2:false,diff:'Easy',  nitrate_abs:'low',      note:'Popular variety with rounded dark-green wavy leaves. Attach to hardscape. Slow grower.'},
  bucephalandra_green_wavy:{group:'Bucephalandra',     name:'Bucephalandra Green Wavy',     tmin:68,tmax:82,light:'Low',   co2:false,diff:'Easy',  nitrate_abs:'low',      note:'Bright green wavy leaves. Smaller than Kedagang — great for nano tanks and small rocks.'},
  // ── Cryptocoryne (additional) ──
  crypt_willisii:          {group:'Cryptocoryne',      name:'Crypt. Willisii',              tmin:68,tmax:82,light:'Low',   co2:false,diff:'Easy',                          note:'Small compact Crypt with narrow green leaves. Excellent undemanding foreground plant.'},
  crypt_pontederiifolia:   {group:'Cryptocoryne',      name:'Crypt. Pontederiifolia',       tmin:68,tmax:82,light:'Low',   co2:false,diff:'Easy',                          note:'Heart-shaped leaves with a distinct midrib. Less prone to melting than most Crypts.'},
  crypt_albida:            {group:'Cryptocoryne',      name:'Crypt. Albida',                tmin:68,tmax:82,light:'Medium',co2:false,diff:'Easy',                          note:'Narrow reddish-brown leaves. Very distinctive Crypt — easy once settled.'},
  // ── Aponogeton ──
  aponogeton_undulatus:    {group:'Aponogeton',        name:'Aponogeton Undulatus',         tmin:65,tmax:82,light:'Medium',co2:false,diff:'Easy',                          note:'Very common in Indian LFS. Wavy light-green leaves grow from a bulb. May go dormant — normal.'},
  aponogeton_crispus:      {group:'Aponogeton',        name:'Aponogeton Crispus',           tmin:65,tmax:82,light:'Medium',co2:false,diff:'Easy',                          note:'Widely available across India. Ruffled bright-green leaves. Fast grower from a bulb.'},
  aponogeton_boivinianus:  {group:'Aponogeton',        name:'Aponogeton Boivinianus',       tmin:65,tmax:82,light:'Medium',co2:false,diff:'Easy',                          note:'Large dark-green leaves with a distinctive bumpy texture. Striking midground or background specimen.'},
  aponogeton_natans:       {group:'Aponogeton',        name:'Aponogeton Natans',            tmin:65,tmax:82,light:'Medium',co2:false,diff:'Easy',                          note:'Indian native found in ponds across South India. Submerged wavy leaves + floating surface leaves. Grows from bulb.'},
  aponogeton_rigidifolius: {group:'Aponogeton',        name:'Aponogeton Rigidifolius',      tmin:68,tmax:82,light:'Medium',co2:false,diff:'Easy',                          note:'Long stiff wavy-edged leaves. Does not go dormant unlike other aponogetons — grows year-round.'},
  // ── Lily & Bulb ──
  red_tiger_lotus:         {group:'Lily & Bulb',       name:'Red Tiger Lotus',              tmin:72,tmax:86,light:'Medium',co2:false,diff:'Easy',                          note:'Grows from a bulb. Deep red leaves. Trim surface pads to keep it a submerged rosette, or let it bloom.'},
  tiger_lotus_green:       {group:'Lily & Bulb',       name:'Green Tiger Lotus',            tmin:72,tmax:86,light:'Medium',co2:false,diff:'Easy',                          note:'Green form of tiger lotus. Same care as the red variety. Very popular in Indian aquarium stores.'},
  barclaya_longifolia:     {group:'Lily & Bulb',       name:'Barclaya Longifolia',          tmin:72,tmax:84,light:'Medium',co2:false,diff:'Medium',                        note:'Long wavy leaves, reddish underside. Grows from a bulb. Soft water brings out the best color.'},
  nymphaea_micrantha:      {group:'Lily & Bulb',       name:'Dwarf Blue Lily',              tmin:68,tmax:84,light:'Medium',co2:false,diff:'Easy',                          note:'Indian native found in South Indian ponds. Grows from a bulb. Produces tiny floating lily flowers above water.'},
  // ── Java Fern (additional) ──
  java_fern_needle:        {group:'Java Fern',         name:'Java Fern Needle Leaf',        tmin:60,tmax:82,light:'Low',   co2:false,diff:'Easy',  nitrate_abs:'low',      note:'Very slender needle-like leaves. Striking attached to thin branches or dragon stone.'},
  java_fern_philippine:    {group:'Java Fern',         name:'Java Fern Philippine',         tmin:60,tmax:82,light:'Low',   co2:false,diff:'Easy',  nitrate_abs:'low',      note:'Broad ruffled leaves — larger than standard Java Fern. Excellent for big driftwood pieces.'},
  // ── Mosses (additional) ──
  weeping_moss:            {group:'Mosses',            name:'Weeping Moss',                 tmin:65,tmax:82,light:'Low',   co2:false,diff:'Easy',  nitrate_abs:'low',      note:'Graceful drooping strands that resemble a weeping willow. Very popular in Indian aquascaping stores.'},
  fissidens:               {group:'Mosses',            name:'Fissidens (Phoenix Moss)',     tmin:65,tmax:78,light:'Medium',co2:false,diff:'Medium', nitrate_abs:'low',      note:'Distinctive feather-like structure. Slow grower but forms a beautiful flat mat on hardscape.'},
  spiky_moss:              {group:'Mosses',            name:'Spiky Moss',                   tmin:65,tmax:82,light:'Low',   co2:false,diff:'Easy',  nitrate_abs:'low',      note:'Textured spiky appearance. Easy to attach to wood and rock. Great shrimp habitat.'},
  taiwan_moss:             {group:'Mosses',            name:'Taiwan Moss',                  tmin:65,tmax:82,light:'Low',   co2:false,diff:'Easy',  nitrate_abs:'low',      note:'Similar to Christmas Moss. Grows in flat overlapping layers. Commonly sold in Indian aquarium shops.'},
  // ── Floating (additional) ──
  azolla:                  {group:'Floating',          name:'Azolla',                       tmin:59,tmax:82,light:'Medium',co2:false,diff:'Easy',  nitrate_abs:'very_high', note:'Tiny fern found in Indian paddy fields. Turns red under bright light. One of the fastest nitrogen absorbers.'},
  amazon_frogbit:          {group:'Floating',          name:'Amazon Frogbit',               tmin:64,tmax:84,light:'Medium',co2:false,diff:'Easy',  nitrate_abs:'very_high', note:'Larger than common frogbit. Long feathery roots provide excellent cover for fry and shrimp.'},
  red_root_floater:        {group:'Floating',          name:'Red Root Floater',             tmin:70,tmax:86,light:'High',  co2:false,diff:'Medium', nitrate_abs:'high',     note:'Vivid red roots and reddish leaf undersides under high light. Increasingly available in Indian stores.'},
  // ── Stem Plants (additional) ──
  limnophila_indica:       {group:'Stem Plants',       name:'Indian Ambulia',               tmin:64,tmax:86,light:'Medium',co2:false,diff:'Easy',  nitrate_abs:'high',     note:'Indian native — found in ponds and rice paddies across India. Very easy, fast growing, and cheap.'},
  limnophila_aquatica:     {group:'Stem Plants',       name:'Giant Ambulia',                tmin:68,tmax:84,light:'Medium',co2:false,diff:'Easy',  nitrate_abs:'high',     note:'Larger and fluffier than Indian Ambulia. Feathery whorled leaves. Commonly available in Indian LFS.'},
  limnophila_heterophylla: {group:'Stem Plants',       name:'Limnophila Heterophylla',      tmin:68,tmax:86,light:'Medium',co2:false,diff:'Easy',  nitrate_abs:'high',     note:'Another Indian native ambulia variant. Adapts well between emersed and submersed growth.'},
  rotala_indica:           {group:'Stem Plants',       name:'Rotala Indica',                tmin:68,tmax:82,light:'Medium',co2:false,diff:'Easy',  nitrate_abs:'high',     note:'Indian native. Commonly sold in local shops as rotala. Small leaves, pink stems under good light.'},
  rotala_green:            {group:'Stem Plants',       name:'Rotala sp. Green',             tmin:68,tmax:82,light:'Medium',co2:false,diff:'Easy',  nitrate_abs:'high',     note:'Green form of rotala. Very easy and fast growing. Good background filler and nitrate absorber.'},
  hygrophila_stricta:      {group:'Stem Plants',       name:'Temple Plant',                 tmin:68,tmax:86,light:'Medium',co2:false,diff:'Easy',  nitrate_abs:'high',     note:'Sold as Temple Plant or Nomaphila stricta in Indian stores. Very large leaves, fast grower, extremely hardy.'},
  hygrophila_pinnatifida:  {group:'Stem Plants',       name:'Hygrophila Pinnatifida',       tmin:68,tmax:82,light:'Medium',co2:false,diff:'Medium', nitrate_abs:'high',    note:'Indian native with lobed leaves — green above, reddish-purple below. Uniquely can be tied to hardscape like an epiphyte.'},
  pogostemon_erectus:      {group:'Stem Plants',       name:'Pogostemon Erectus',           tmin:72,tmax:82,light:'High',  co2:true, diff:'Medium',                        note:'Bright green needle-like whorls forming striking vertical columns. Increasingly available in Indian stores.'},
  lobelia_cardinalis:      {group:'Stem Plants',       name:'Lobelia Cardinalis (Dwarf)',   tmin:60,tmax:82,light:'Medium',co2:false,diff:'Easy',  nitrate_abs:'medium',   note:'Lush green above, reddish-purple below. Rosette form makes a great midground. Undemanding and widely available.'},
  hydrocotyle_tripartita:  {group:'Stem Plants',       name:'Hydrocotyle Tripartita',       tmin:68,tmax:82,light:'Medium',co2:false,diff:'Easy',  nitrate_abs:'medium',   note:'Clover-like leaves grow upright or carpet depending on light intensity. Very popular in Indian aquascaping.'},
  nesaea_crassicaulis:     {group:'Stem Plants',       name:'Nesaea Crassicaulis',          tmin:68,tmax:82,light:'High',  co2:true, diff:'Medium',                        note:'Orange-red stems under high light. Makes a warm colour contrast. Increasingly available in Indian stores.'},
  didiplis_diandra:        {group:'Stem Plants',       name:'Didiplis Diandra',             tmin:65,tmax:82,light:'High',  co2:true, diff:'Medium',                        note:'Needle-like leaves turn deep red under strong light. CO2 recommended for best colour.'},
  persicaria_sp_red:       {group:'Stem Plants',       name:'Persicaria sp. Red',           tmin:65,tmax:82,light:'High',  co2:false,diff:'Medium',                        note:'Bright red broad leaves under strong light. Fast grower. Becoming common in Indian aquascaping shops.'},
  ottelia_alismoides:      {group:'Stem Plants',       name:'Ottelia Alismoides',           tmin:65,tmax:86,light:'Medium',co2:false,diff:'Medium',                        note:'Indian native found in ponds and ditches. Large oval leaves. Needs soft water; may melt in very hard water.'},
  nymphoides_indica:       {group:'Stem Plants',       name:'Nymphoides Indica',            tmin:65,tmax:86,light:'Medium',co2:false,diff:'Easy',  nitrate_abs:'high',     note:'Indian native. Round floating leaves with small white fringed flowers above water. Very common in Indian ponds.'},
  hydrocotyle_leucocephala:{group:'Stem Plants',       name:'Brazilian Pennywort',          tmin:64,tmax:84,light:'Medium',co2:false,diff:'Easy',  nitrate_abs:'medium',   note:'Fast growing pennywort with round leaves. Can float or be planted. Excellent beginner stem plant.'},
  blyxa_echinosperma:      {group:'Stem Plants',       name:'Blyxa Echinosperma',           tmin:68,tmax:82,light:'Medium',co2:false,diff:'Easy',  nitrate_abs:'low',      note:'Indian native grass-like rosette. Found in South Indian waterways. Easier than Blyxa japonica.'},
  nymphoides_hydrophylla:  {group:'Stem Plants',       name:'Nymphoides Hydrophylla',       tmin:65,tmax:86,light:'Medium',co2:false,diff:'Easy',  nitrate_abs:'high',     note:'Indian native water snowflake. Triangular floating leaves with fringed yellow flowers. Very common in Indian ponds.'},
  // ── Foreground & Carpet (additional) ──
  glossostigma_elatinoides:{group:'Foreground & Carpet',name:'Glossostigma',               tmin:59,tmax:80,light:'High',  co2:true, diff:'Advanced',nitrate_abs:'low',     note:'One of the smallest carpet plants. Needs very high light and CO2 — will not carpet under low light.'},
  lilaeopsis_brasiliensis: {group:'Foreground & Carpet',name:'Brazilian Microsword',       tmin:60,tmax:82,light:'Medium',co2:false,diff:'Medium', nitrate_abs:'low',      note:'Dense grass-like carpet. Spreads via runners but slower than hairgrass without CO2.'},
  echinodorus_tenellus:    {group:'Foreground & Carpet',name:'Narrow Chain Sword',         tmin:60,tmax:82,light:'Medium',co2:false,diff:'Easy',  nitrate_abs:'low',      note:'Thin grass-like leaves spread via runners. Easy foreground plant that does not need CO2.'},
  hydrocotyle_verticillata:{group:'Foreground & Carpet',name:'Whorled Pennywort',          tmin:64,tmax:84,light:'Medium',co2:false,diff:'Easy',  nitrate_abs:'medium',   note:'Small coin-shaped leaves on upright stems. Stays low under bright light; grows tall in shade.'},
  mayaca_fluviatilis:      {group:'Foreground & Carpet',name:'Mayaca (Bog Moss)',          tmin:64,tmax:82,light:'Medium',co2:false,diff:'Easy',  nitrate_abs:'medium',   note:'Soft feathery texture resembling moss. Can be kept as a low foreground fill or a dense midground clump.'},
};

var GROUP_POS = {
  'Foreground & Carpet':'Foreground', 'Mosses':'Foreground', 'Bucephalandra':'Foreground',
  'Floating':'Floating', 'Riparian / Emersed':'Emersed',
  'Anubias':'Midground', 'Cryptocoryne':'Midground', 'Java Fern':'Midground', 'Lily & Bulb':'Midground',
  'Swords & Rosettes':'Background', 'Aponogeton':'Background', 'Stem Plants':'Background'
};

// ===== FERTILIZER PRESETS =====
var FERT = {
  flourish:      {name:'Seachem Flourish',         ml_per_gal:0.042, freq:3, note:'Comprehensive planted aquarium supplement'},
  flourish_iron: {name:'Seachem Flourish Iron',    ml_per_gal:0.042, freq:3, note:'Iron and manganese supplement for green plants'},
  flourish_excel:{name:'Seachem Flourish Excel',   ml_per_gal:0.125, freq:2, note:'Liquid carbon — daily or every other day'},
  easy_green:    {name:'Easy Green All-in-One',    ml_per_gal:0.1,   freq:7, note:'Popular all-in-one liquid fertilizer'},
  thrive:        {name:'NilocG Thrive',            ml_per_gal:0.05,  freq:7, note:'Complete macro and micro fertilizer'},
  thrive_plus:   {name:'NilocG Thrive+',           ml_per_gal:0.05,  freq:3, note:'High-light tank all-in-one'},
  apt_complete:  {name:'2Hr APT Complete',         ml_per_gal:0.095, freq:3, note:'All-in-one macro+micro — 2–3× per week'},
  apt_zero:      {name:'2Hr APT Zero',             ml_per_gal:0.095, freq:3, note:'No-N no-P version for high-tech CO2 tanks'},
  apt_fix:       {name:'2Hr APT Fix',              ml_per_gal:0.126, freq:1, note:'Liquid carbon — daily dosing'},
  custom:        {name:'Custom Fertilizer',        ml_per_gal:null,  freq:7, note:'Enter your own dose and schedule'},
};

var ALGAE_DATA = {
  // type:'fresh' = freshwater only, type:'salt' = saltwater only, type:'both' = applies to both
  brown_diatom: {
    type:'both',
    name: 'Brown Diatom Algae',
    appearance: 'Brown or rust-coloured dusty coating on glass, substrate, decorations and leaves.',
    causes: ['New tank (most common in first 3 months)', 'Low light — diatoms thrive where green algae cannot', 'High silicate from tap water or new substrate', 'Too few plants to compete for nutrients'],
    fix: ['Add nerite snails or otocinclus — they eat diatoms very effectively', 'Wipe glass and decorations during water changes', 'Rinse or replace new substrate to reduce silicate release', 'Slightly increase light duration (aim 7-8 h/day)', 'Be patient — diatoms nearly always disappear on their own within 2-3 months as the tank matures'],
    prevention: 'Diatoms are a normal part of tank maturation. A cycled tank with healthy plant growth naturally outcompetes them.',
    search: 'brown+diatom+algae+aquarium',
    img: 'https://cdn.shopify.com/s/files/1/0230/7266/9773/files/Diatoms_Nate_B.jpg?v=1751606902'
  },
  green_spot: {
    type:'fresh',
    name: 'Green Spot Algae (GSA)',
    appearance: 'Hard, dark green circular spots on slow-growing plant leaves and glass. Very difficult to scrape off.',
    causes: ['Low phosphate (PO4 below 1 ppm) — counterintuitively, GSA thrives when phosphate is too low', 'Bright light without enough nutrients', 'CO2 fluctuation or too little CO2 for the light level'],
    fix: ['Dose phosphate fertiliser to raise PO4 to 1-2 ppm', 'Scrape spots off glass with a razor blade or credit card', 'Reduce light by 1-2 hours if not running CO2', 'Ensure CO2 is stable if running injected CO2 — fluctuations cause GSA'],
    prevention: 'Keep phosphate above 1 ppm and light duration matched to your fertilisation and CO2 level.',
    search: 'green+spot+algae+aquarium+glass',
    img: 'https://encrypted-tbn0.gstatic.com/images?q=tbn:ANd9GcRZTtvrxsaS2GaIXBik1vrIb9QUM2sCopAwu99TzHMR7A&s=10'
  },
  bba: {
    type:'fresh',
    name: 'Black Beard Algae (BBA)',
    appearance: 'Dark grey or black tufts of short hair on plant edges, hardscape, and equipment. Feels rough to the touch.',
    causes: ['CO2 fluctuation — the most common cause. Levels that rise and fall trigger BBA', 'Low or inconsistent CO2 in a well-lit tank', 'Uneven flow creating dead spots', 'Ammonium spike'],
    fix: ['Stabilise CO2 — keep injection constant, never turn CO2 off between lights-on periods', 'Spot-treat with liquid carbon (e.g. Excel/Easycarbo) directly on the algae using a syringe with flow off — it turns pink then dies', 'Siamese algae eaters and amano shrimp graze on soft BBA', 'Improve flow to eliminate dead spots', 'Manual removal: remove affected leaves, scrub hardscape outside the tank'],
    prevention: 'Consistent CO2 is the single best prevention. If no CO2, reduce light to match nutrient level.',
    search: 'black+beard+algae+BBA+aquarium',
    img: 'https://encrypted-tbn0.gstatic.com/images?q=tbn:ANd9GcSMgpXYGfjH5boFV5Hq55r_CFpF2vdRjNSeTDUtSmT90g&s=10'
  },
  hair_algae: {
    type:'both',
    name: 'Hair / Thread Algae',
    appearance: 'Long, bright or dark green filaments. Looks like wet hair or cotton wool on plants, substrate and decor.',
    causes: ['Excess light duration (over 8 h without CO2)', 'High nutrients — especially nitrate above 20 ppm', 'Insufficient plant mass to consume nutrients', 'Poor or inconsistent CO2'],
    fix: ['Reduce light to 6-7 h/day immediately', 'Manually remove as much as possible by twisting a toothbrush through it', 'Add fast-growing floating plants (duckweed, frogbit) to consume excess nutrients', 'Amano shrimp eat hair algae — a group of 5-10 makes a visible difference', 'Consider a liquid carbon dose during outbreak'],
    prevention: 'Balance light, nutrients and plant mass. A heavily planted tank rarely suffers hair algae.',
    search: 'hair+algae+thread+algae+aquarium',
    img: 'https://cdn.shopify.com/s/files/1/0561/9308/9617/files/hair-algae.png?v=1782749084'
  },
  cyanobacteria: {
    type:'fresh',
    name: 'Blue-Green Algae (Cyanobacteria)',
    appearance: 'Slimy blue-green, dark green, or reddish-black sheets that smother substrate, plants and decor. Smells musty.',
    causes: ['High organic waste — overfeeding or infrequent water changes', 'Poor circulation and dead spots', 'Very low nitrate (below 5 ppm) — cyanobacteria can fix nitrogen from the air', 'New tank with unstable nutrient balance'],
    fix: ['Manual removal: syphon it out during water changes. Wear gloves — some strains produce toxins', 'Improve circulation — add a small powerhead or relocate filter output', 'Do 3 consecutive daily 30% water changes', 'A 3-day blackout (cover the tank completely) weakens it significantly', 'Erythromycin (antibiotic) is a last resort — effective but disrupts beneficial bacteria. Consult an aquarium store.'],
    prevention: 'Regular water changes, good flow, and avoiding overfeeding. Keep nitrate above 5 ppm.',
    search: 'cyanobacteria+blue+green+algae+aquarium',
    img: 'https://aquascapinglove.com/wp-content/uploads/2019/10/blue-green-aquarium-algae-smear.jpg'
  },
  green_dust: {
    type:'fresh',
    name: 'Green Dust Algae (GDA)',
    appearance: 'Thin, hazy green film on glass that looks like green dust or a dirty smear. Wipes off easily but returns quickly.',
    causes: ['Excess light duration', 'New tank with unstable water chemistry', 'Low silicate (different mechanism from GSA)'],
    fix: ['Do NOT wipe it off for 3-4 weeks — let it complete its life cycle and die off naturally', 'After 3-4 weeks the cells will release and you can wipe the glass clean', 'Reduce light by 1-2 hours', 'Nerite snails keep on top of it once the initial bloom passes'],
    prevention: 'GDA outbreaks are common in new tanks and usually self-resolve. Nerite snails are the best long-term control.',
    search: 'green+dust+algae+aquarium+glass',
    img: 'https://preview.redd.it/green-dust-algae-v0-s74bk5961oag1.jpg?width=640&crop=smart&auto=webp&s=bf8fed7d5d0e7dffeac64f322ac72973e2386142'
  },
  staghorn: {
    type:'fresh',
    name: 'Staghorn Algae',
    appearance: 'Grey or blue-grey branching tufts, like tiny antlers. Appears on plant edges, equipment, and hardscape. Feels rough.',
    causes: ['Very similar to BBA — CO2 fluctuation is the primary cause', 'Low CO2 with moderate to high light', 'Ammonium spikes from overfeeding or decomposing plant matter'],
    fix: ['Same approach as BBA — stabilise CO2 above all else', 'Spot-dose with liquid carbon (Excel/Easycarbo) directly on affected areas with flow off', 'Manual removal of badly affected leaves', 'Amano shrimp will graze on it', 'Reduce light if not running CO2'],
    prevention: 'Consistent CO2 and good tank hygiene. Remove decomposing plant matter promptly.',
    search: 'staghorn+algae+aquarium',
    img: 'https://encrypted-tbn0.gstatic.com/images?q=tbn:ANd9GcSiaz9x9zTIJk53xoao6_O_0numyC1KvtFO7HBkF3ojzI-Fqzuu48v_dC4&s=10'
  },
  fuzz_algae: {
    type:'fresh',
    name: 'Fuzz Algae',
    appearance: 'Short, soft green fuzz covering plant leaves, hardscape, and substrate. Looks like a fine green beard. Usually 2-10 mm long.',
    causes: ['Moderate excess of nutrients — common in young planted tanks finding their balance', 'Inconsistent fertilisation', 'Moderate light with low plant mass'],
    fix: ['Manual removal by wiping leaves gently', 'Otocinclus and amano shrimp eat fuzz algae very effectively', 'Increase plant mass so plants can outcompete the algae for nutrients', 'Add floating plants for rapid nutrient uptake'],
    prevention: 'Fuzz algae is a sign of a tank finding its balance. A thriving plant mass and a few shrimp or otocinclus will keep it in check.',
    search: 'fuzz+algae+aquarium+plants',
    img: 'https://encrypted-tbn0.gstatic.com/images?q=tbn:ANd9GcSeu61mjWRvSr_wWgqnwygPxqvHtTM1DUaFvX-7msJ9w4GWEW0bAdUv73s&s=10'
  },
  // ===== SALTWATER ALGAE =====
  reef_cyano: {
    type:'salt',
    name: 'Red Slime Algae (Cyanobacteria)',
    appearance: 'Slimy red, purple, or dark maroon sheets blanketing the sandbed, rocks, and corals. Leaves a reddish film when disturbed.',
    causes: ['Low flow — dead spots are the number one cause in reef tanks', 'High nutrients — elevated nitrate and phosphate from overfeeding or insufficient skimming', 'New reef tank with unstable nutrient cycling', 'Poor gas exchange and low oxygen'],
    fix: ['Increase flow — aim for 20-40x tank volume turnover per hour with powerheads', 'Manual removal: syphon it off during water changes (skim the surface off the sandbed)', 'Reduce feeding and check skimmer is producing wet skim', '3-day blackout in a pinch — cover the tank completely', 'Chemi-Clean (or similar oxygen-based product) is an effective last resort — follow dosage carefully and have extra aeration running'],
    prevention: 'Good flow, consistent feeding, and an effective protein skimmer prevent cyano. Keep nitrate under 20 ppm (reef: under 5 ppm).',
    search: 'red+slime+algae+cyanobacteria+reef+tank',
    img: 'https://reefedition.com/wp-content/uploads/2020/03/cyano-on-sand-bed.jpg'
  },
  dinoflagellates: {
    type:'salt',
    name: 'Dinoflagellates (Dinos)',
    appearance: 'Golden-brown or rust-coloured slimy strands with tiny bubbles attached. Blankets the sandbed and rocks. Often has a distinctive sweet or musty smell.',
    causes: ['Ultra-low nutrients — dinos thrive when nitrate is near 0 and phosphate is undetectable', 'Common in new reef tanks (first 2-4 months) that are run too lean', 'Poor biodiversity in the sandbed — insufficient microfauna', 'Insufficient flow in certain areas'],
    fix: ['Raise nutrients deliberately — dinos hate a healthy nutrient level. Target nitrate 2-5 ppm and phosphate 0.03-0.05 ppm', 'Manual removal: syphon or blow off with a turkey baster during each water change', '3-day complete lights-out — dinos are photosynthetic and cannot survive extended darkness', 'Increase biodiversity: add copepods, amphipods, and a healthy sandbed', 'Be patient — dino outbreaks in new tanks often self-resolve within 2-3 months as the tank matures'],
    prevention: 'Avoid running ultra-low nutrients in a new tank. Build biodiversity before cutting nutrients.',
    search: 'dinoflagellates+dinos+reef+tank+saltwater',
    img: 'https://i.redd.it/fwk0m5rnynf71.jpg'
  },
  bryopsis: {
    type:'salt',
    name: 'Bryopsis (Feather Algae)',
    appearance: 'Dense, bright green feathery or fern-like tufts growing from rocks and surfaces. Looks like tiny pine trees. Very difficult to pull out — fragments regrow.',
    causes: ['Nutrient imbalance — commonly linked to low magnesium relative to other parameters', 'Fragments introduced on live rock or coral frags', 'Inadequate herbivore population'],
    fix: ['Raise magnesium to 1400-1500 ppm — high Mg is the most reliable fix for bryopsis. Use magnesium chloride or a two-part Mg supplement', 'Manual removal with gloves — pull out as much as possible (wear gloves as some people react to it)', 'Emerald mithrax crabs (1 per 20 gallons) eat bryopsis actively', 'Vibrant (probiotic liquid) has been effective for many reef keepers — dose weekly', 'Aggressive manual removal combined with Mg elevation usually resolves it within 4-6 weeks'],
    prevention: 'Dip all coral frags and live rock before adding to the tank. Maintain Mg above 1300 ppm.',
    search: 'bryopsis+feather+algae+reef+tank+remove',
    img: 'https://encrypted-tbn0.gstatic.com/images?q=tbn:ANd9GcSBPMN1J0jxLJVCCd7-sJ0Rn4TXdC_QHvKJRUz0GA&s=10'
  },
  reef_gha: {
    type:'salt',
    name: 'Green Hair Algae (Reef)',
    appearance: 'Dense, bright or olive-green filaments covering rocks, the sandbed, and coral bases. Can form thick mats if left unchecked.',
    causes: ['Elevated nitrate (above 10 ppm for reef) or phosphate (above 0.1 ppm)', 'Insufficient herbivore population', 'Excess light or lighting duration over 10 hours', 'Inadequate nutrient export — skimmer not pulling enough'],
    fix: ['Increase herbivores: turbo snails, urchins, lawnmower blenny, and tangs (yellow tang or kole tang are excellent GHA grazers)', 'Manual removal: pull and scrape off as much as possible — do not let it go to seed', 'Review feeding — reduce amount or frequency if nutrients are high', 'Check skimmer output: aim for wet skim to export more dissolved organics', 'Reduce light duration to 8-9 hours during the outbreak'],
    prevention: 'A healthy CUC with turbo snails and a tang will prevent most GHA in a stable reef. Keep nitrate under 10 ppm.',
    search: 'green+hair+algae+reef+tank+saltwater',
    img: 'https://encrypted-tbn0.gstatic.com/images?q=tbn:ANd9GcQ2XZrYwYWP9uyJHJJDVa4tAjOFSRU9Y5kqpIw&s=10'
  }
};
var DISEASE_DATA = {
  // type:'fresh' = freshwater only, type:'salt' = saltwater only, type:'both' = applies to both
  ich: {
    type:'fresh',
    name: 'Ich (White Spot)',
    symptom_tag: 'Tiny white salt-like spots on body and fins',
    symptoms: ['White spots resembling grains of salt on fins and body', 'Fish flashing or scratching against surfaces', 'Clamped fins, lethargy, loss of appetite', 'Spots may disappear and reappear as the parasite cycles'],
    causes: 'Ichthyophthirius multifiliis — a parasitic protozoan. Triggered by temperature stress, new fish, or contaminated equipment.',
    treatment: ['Raise temperature gradually to 28-30°C (82-86°F) — speeds up the parasite life cycle making treatment more effective', 'Mild cases: heat treatment alone can work — hold at 30°C for 5-7 days with daily 25% water changes (free, no medication needed)', 'Medication: malachite green or methylene blue are widely available in Indian fish shops at low cost and very effective', 'Continue treatment for at least 2 days after all spots disappear — you are treating the free-swimming stage, not the visible spots', 'Remove carbon from filter during treatment'],
    prevention: 'Quarantine all new fish for 2-4 weeks. Maintain stable water temperature. Avoid sudden temperature drops.',
    search: 'ich+white+spot+disease+fish'
  },
  velvet: {
    type:'fresh',
    name: 'Velvet (Gold Dust Disease)',
    symptom_tag: 'Fine gold or rust-coloured dust on body, clamped fins',
    symptoms: ['Fine gold, yellow or rust-coloured dust visible on skin — use a torch in a dark room', 'Clamped fins, rapid gill movement, scratching', 'Fish may appear to shimmer or glitter', 'Lethargy and loss of appetite'],
    causes: 'Oodinium (Piscinoodinium pillulare) — a dinoflagellate parasite. Very contagious and can kill within days if untreated.',
    treatment: ['Dim or cover the tank — the parasite requires light to survive; darkness slows its spread', 'Raise temperature to 28°C (82°F)', 'Treat with copper-based medication (e.g. Seachem Cupramine) or velvet-specific treatment. India alternative: malachite green is more accessible and effective against velvet', 'Remove carbon from filter. Continue treatment for the full recommended course', 'Daily water changes during treatment'],
    prevention: 'Quarantine all new fish. Keep water quality high. Velvet spreads extremely fast — treat the whole tank at first sign.',
    search: 'velvet+disease+oodinium+fish'
  },
  fin_rot: {
    type:'both',
    name: 'Fin Rot',
    symptom_tag: 'Frayed, ragged, or dissolving fins',
    symptoms: ['Fins look tattered, frayed or have white edges', 'Fins may appear shorter over time as they dissolve', 'Red or inflamed base of fins in severe cases', 'Tail or fins may look semi-transparent'],
    causes: 'Bacterial infection (Aeromonas, Pseudomonas, Flavobacterium). Usually secondary to poor water quality, injury from fin nipping, or stress.',
    treatment: ['Improve water quality immediately — test and do a 30% water change; fin rot will not heal in poor water', 'Identify and remove any fin-nipping tankmates', 'Medication: antibacterial such as API Fin and Body Cure or Waterlife Myxazin. India alternatives: potassium permanganate (PP) dip (5 mg/L for 15-30 min) or methylene blue — both widely available at fish shops or pharmacies', 'Add non-iodised aquarium salt (1 tsp per 10 L) to aid recovery — skip for scaleless fish like loaches', 'Fins will regrow once infection clears — may take several weeks'],
    prevention: 'Maintain excellent water quality. Keep nitrates below 20 ppm. Remove fin-nipping fish.',
    search: 'fin+rot+bacterial+infection+fish'
  },
  dropsy: {
    type:'both',
    name: 'Dropsy',
    symptom_tag: 'Severe bloating, raised pinecone-like scales',
    symptoms: ['Severely bloated abdomen', 'Scales sticking out like a pinecone when viewed from above', 'Lethargic, hiding, loss of appetite', 'Possible ulcers or sores'],
    causes: 'Bacterial infection causing kidney failure and fluid accumulation. Usually a sign of serious internal damage — poor water quality, stress, or other underlying illness.',
    treatment: ['Isolate the fish immediately in a hospital tank', 'Add Epsom salt (1 tsp per 40 L) to help reduce fluid retention', 'Antibacterial medication is needed: kanamycin or maracyn if available. India alternatives: oxytetracycline (aquarium or vet grade) or metronidazole (Flagyl from pharmacies) for suspected internal bacterial/parasitic cause', 'Note: dropsy has a poor prognosis — many fish do not survive even with treatment. Early detection improves the odds.', 'Keep water pristine and reduce stress as much as possible'],
    prevention: 'Maintain excellent water quality and avoid chronic stress. Quarantine new fish. Feed a varied high-quality diet.',
    search: 'dropsy+pinecone+disease+fish'
  },
  columnaris: {
    type:'both',
    name: 'Columnaris (Mouth Fungus / Saddleback)',
    symptom_tag: 'White/grey patches near mouth or body — often mistaken for fungus',
    symptoms: ['White or grey-yellow lesions around the mouth, gills, or along the body', 'May look like fungus but is actually bacterial', 'Gills may look pale or brown, fish gasping at surface', '"Saddleback" lesion across the back is common in severe cases', 'Rapid progression — fish can die within 24-48 hours'],
    causes: 'Flexibacter columnaris — a highly contagious bacterial infection. Triggered by poor water quality, high temperature, or stress.',
    treatment: ['Act fast — columnaris progresses very rapidly and can kill within 24-48 hours', 'Antibacterial medication: kanamycin + furanace is most effective but hard to find in India. India alternatives: oxytetracycline or enrofloxacin (from a vet) — both work well', 'Lower temperature slightly if fish tolerate it — columnaris thrives above 28°C', 'Improve oxygenation — add an air stone', 'Remove carbon from filter. Do daily 25% water changes'],
    prevention: 'Maintain water quality and keep temperature stable. Quarantine new fish. Avoid overcrowding.',
    search: 'columnaris+mouth+fungus+fish+disease'
  },
  swim_bladder: {
    type:'both',
    name: 'Swim Bladder Disorder',
    symptom_tag: 'Swimming sideways, upside down, or unable to rise/sink',
    symptoms: ['Fish floats to the surface involuntarily', 'Fish sinks to the bottom and cannot swim up', 'Fish swims at a tilted or sideways angle', 'Distended abdomen in some cases'],
    causes: 'Can be physical (constipation, cyst, injury) or bacterial. Overfeeding is the most common cause. Gulping air at the surface is also a factor in some fish.',
    treatment: ['Fast the fish for 2-3 days — this resolves most constipation-related cases', 'Feed a skinned, blanched pea after the fast — a natural laxative', 'If no improvement, treat with antibacterial medication in case of internal infection', 'Adjust water level if fish cannot reach the surface to breathe', 'Some cases are permanent if caused by physical injury or cyst'],
    prevention: 'Avoid overfeeding. Feed small amounts twice daily rather than one large meal. Avoid feeding dried food exclusively — soak pellets before feeding.',
    search: 'swim+bladder+disorder+fish+treatment'
  },
  popeye: {
    type:'both',
    name: 'Pop-eye (Exophthalmia)',
    symptom_tag: 'One or both eyes bulging outward',
    symptoms: ['One eye (unilateral) or both eyes (bilateral) visibly protruding', 'Cloudy or damaged eye surface in severe cases', 'Fish may still eat and swim normally in mild cases', 'Bilateral pop-eye is usually more serious than one eye alone'],
    causes: 'Fluid build-up behind the eye caused by bacterial infection or injury. Unilateral usually indicates injury. Bilateral usually indicates systemic bacterial infection.',
    treatment: ['Isolate in a hospital tank', 'Treat with broad-spectrum antibacterial. India: oxytetracycline is widely available and effective — follow dosage on packaging. Kanamycin works well if available.', 'Add Epsom salt (1 tsp per 40 L) to reduce swelling', 'Keep water pristine — daily 25% water changes in hospital tank', 'Recovery takes time — the eye may not fully return to normal even after infection clears'],
    prevention: 'Maintain water quality. Avoid sharp decorations that can injure fish. Quarantine new arrivals.',
    search: 'pop+eye+exophthalmia+fish+treatment'
  },
  hith: {
    type:'both',
    name: 'Hole in the Head (HITH)',
    symptom_tag: 'Pits or eroded holes on head and lateral line',
    symptoms: ['Small pits or cavities on the head and along the lateral line', 'Pits may release white, stringy mucus', 'Most common in cichlids (oscars, discus, severums) and large catfish', 'Fish may still eat and behave normally in early stages'],
    causes: 'Hexamita parasite combined with nutritional deficiencies (vitamin C, D, minerals) and poor water quality. Activated carbon is also suspected as a contributing factor.',
    treatment: ['Improve water quality immediately — large water changes and reduce nitrates below 10 ppm', 'Remove activated carbon from filter', 'Treat with metronidazole (Flagyl) — the most accessible option in India. Flagyl 400mg tablets are available at pharmacies without prescription. Crush 1 tablet, dissolve in a small cup of tank water, add to food or directly to the hospital tank (1 tablet per 40 L). Repeat every 48 hours for 3 doses.', 'Supplement diet with vitamin C — crush vitamin C tablets and mix with food', 'Improve diet — reduce dry pellets, add frozen bloodworms, prawns, or varied fresh foods'],
    prevention: 'Excellent water quality with low nitrates. Varied high-quality diet. Avoid long-term use of activated carbon in filter.',
    search: 'hole+in+the+head+HITH+cichlid+disease'
  },
  flukes: {
    type:'both',
    name: 'Flukes (Gill & Skin Flukes)',
    symptom_tag: 'Flashing and scratching, excess mucus, rapid gilling',
    symptoms: ['Fish scratching or flashing (rubbing) against surfaces repeatedly', 'Rapid gill movement or gasping at surface', 'Excess mucus on body — cloudy or slimy appearance', 'Redness or inflammation around gills', 'Clamped fins'],
    causes: 'Microscopic flatworm parasites — Dactylogyrus (gill flukes) and Gyrodactylus (skin flukes). Introduced via new fish, plants, or water.',
    treatment: ['Treat with praziquantel-based medication (e.g. Hikari PraziPro, Sera Tremazol). India alternatives: fenbendazole (Panacur dog dewormer — 1g per 100 L) is accessible and effective. Potassium permanganate (PP) dips (10 mg/L for 30 min) also work for skin flukes.', 'Skin flukes reproduce live young; gill flukes lay eggs — both require repeat treatments 5-7 days apart to catch all life stages', 'Raise temperature slightly to 28-30°C during treatment to speed up the parasite life cycle', 'Do a 30% water change before each treatment round'],
    prevention: 'Quarantine all new fish. Dip new plants in a potassium permanganate solution before adding to tank.',
    search: 'gill+flukes+skin+flukes+fish+treatment'
  },
  anchor_worm: {
    type:'both',
    name: 'Anchor Worm (Lernaea)',
    symptom_tag: 'Visible worm-like parasites attached to body or fins',
    symptoms: ['Thin, white or green thread-like worms visibly attached to the skin, fins, or gill cover', 'Red, inflamed attachment sites', 'Fish may flash or rub against surfaces', 'Ulcers or sores at attachment points'],
    causes: 'Lernaea cyprinacea — a crustacean parasite, not actually a worm. Introduced via new fish, live plants, or water from an infected source.',
    treatment: ['Remove worms individually with tweezers or forceps — grasp as close to skin as possible and pull gently', 'Medication: diflubenzuron (Dimilin) if available. India alternative: potassium permanganate (PP) dips are the most accessible option — 10 mg/L for 30 minutes, repeat once a week for 3-4 weeks to catch all larval stages', 'Apply povidone-iodine (Betadine) to attachment wounds after removal to prevent secondary infection', 'Do water changes between treatment rounds'],
    prevention: 'Quarantine all new fish for 4 weeks. Avoid adding pond fish to aquariums.',
    search: 'anchor+worm+lernaea+fish+treatment'
  },
  saprolegnia: {
    type:'fresh',
    name: 'Fungal Infection (Saprolegnia)',
    symptom_tag: 'White cotton-wool tufts on body, fins, or wounds',
    symptoms: ['Fluffy white or grey cotton-like growth on skin, fins, mouth, or eyes', 'Usually appears on an existing wound, ulcer, or site of injury', 'Affected area may appear red or raw underneath the growth', 'Fish may become lethargic and stop eating'],
    causes: 'Saprolegnia fungus — opportunistic, attacks stressed or injured fish. Triggered by poor water quality, physical injury, or a secondary infection following ich or fin rot.',
    treatment: ['Isolate the fish if possible', 'Treat with antifungal medication — methylene blue, malachite green, or aquarium salt baths (1 tsp per litre for 15-30 min)', 'Salt baths are widely available in India and very effective for mild cases', 'Address the underlying wound or bacterial infection causing it', 'Improve water quality — do a 30% water change and clean the filter'],
    prevention: 'Prevent injury during handling and transport. Treat wounds promptly. Maintain good water quality.',
    search: 'saprolegnia+fungal+infection+fish+cotton+wool'
  },
  aeromonas: {
    type:'both',
    name: 'Bacterial Ulcer (Aeromonas / Red Sores)',
    symptom_tag: 'Red open sores, ulcers, or bleeding patches on body',
    symptoms: ['Red, open sores or ulcers on the body or fins', 'Reddening around the base of fins, vent, or belly', 'Haemorrhaging (bleeding) under the skin', 'Fish may appear bloated or lethargic', 'Scale loss around the ulcer site'],
    causes: 'Aeromonas or Pseudomonas bacteria — opportunistic pathogens that strike when fish are stressed or water quality is poor. Very common in Indian aquariums with fluctuating water parameters.',
    treatment: ['Perform a 30-40% water change immediately', 'Treat with broad-spectrum antibacterial medication — enrofloxacin or oxytetracycline if available', 'Salt the tank lightly (1-2 tsp per 10 L) to reduce osmotic stress', 'For surface ulcers: gently apply povidone-iodine (Betadine) to the wound with a cotton swab during a brief net transfer', 'Continue treatment for 5-7 days even if the fish looks better'],
    prevention: 'Consistent water changes, avoid overcrowding, and quarantine new fish for 2-4 weeks.',
    search: 'aeromonas+bacterial+ulcer+red+sores+fish'
  },
  trichodina: {
    type:'fresh',
    name: 'Trichodina (Protozoan Parasite)',
    symptom_tag: 'Flashing, excess slime, grey haze on skin or gills',
    symptoms: ['Fish rubbing or scratching against tank walls, substrate, or decorations (flashing)', 'Excess mucus — body looks cloudy or has a grey-white haze', 'Clamped fins, rapid gill movement', 'Loss of appetite and lethargy', 'Looks similar to velvet but without the gold-dust shimmer'],
    causes: 'Trichodina — a circular protozoan parasite that lives on the skin and gills. Very common in fish from Indian fish shops and farms due to overcrowding during transport.',
    treatment: ['Salt treatment is the first line — raise salinity to 2-3 tsp per 10 L for 5-7 days (check fish tolerance first)', 'Formalin-based treatments or malachite green are effective for persistent cases', 'Increase temperature slightly to 28-30°C (if fish tolerate it) to speed up parasite life cycle', 'Do a 30% water change before starting treatment', 'Treat for at least 7-10 days to catch all life cycle stages'],
    prevention: 'Quarantine new fish for 2-4 weeks. A prophylactic salt bath before adding new fish helps.',
    search: 'trichodina+fish+parasite+flashing+slime'
  },
  fish_tb: {
    type:'both',
    name: 'Fish Tuberculosis (Wasting Disease)',
    symptom_tag: 'Gradual wasting, curved spine, hollow belly — no response to treatment',
    symptoms: ['Progressive weight loss despite eating normally', 'Hollow or sunken belly', 'Curved or kinked spine (lordosis/scoliosis)', 'Pale colour, fin erosion, raised scales', 'Fish declines slowly over weeks or months — does not respond to standard treatments'],
    causes: 'Mycobacterium marinum — a chronic bacterial infection. More common than hobbyists realise. Fish often arrive already infected from farms. There is no reliable cure.',
    treatment: ['There is no effective treatment — infected fish should be humanely euthanised to prevent spread', 'Remove and euthanise affected fish promptly', 'Do a full tank disinfection: drain, clean all surfaces with a dilute bleach solution (1:10), rinse thoroughly, and re-cycle before restocking', 'Note: Mycobacterium marinum can cause skin granulomas in humans — wear gloves when handling tank water if you have cuts'],
    prevention: 'Buy fish from reputable sources. Quarantine all new fish. Avoid buying visibly thin or lethargic fish.',
    search: 'fish+tuberculosis+mycobacterium+wasting+disease+aquarium'
  },
  // ===== SALTWATER DISEASES =====
  marine_ich: {
    type:'salt',
    name: 'Marine Ich (Cryptocaryon)',
    symptom_tag: 'Tiny white salt-like spots on body and fins',
    symptoms: ['White spots like grains of salt on fins and body — identical appearance to freshwater ich but a completely different parasite', 'Fish flashing or rubbing against rocks', 'Rapid breathing, clamped fins, lethargy', 'Spots may disappear and reappear as the parasite cycles through its life stage'],
    causes: 'Cryptocaryon irritans — a ciliate protozoan specific to saltwater fish. Triggered by stress, new fish additions, or temperature swings.',
    treatment: ['CRITICAL: Do NOT use malachite green or freshwater ich treatments — they do not work on Cryptocaryon and will harm marine inverts', 'Move all fish to a quarantine tank (QT) — the main tank must remain fish-free for at least 6-8 weeks to break the parasite life cycle (tomonts need a fish host to survive)', 'Copper treatment in QT: Seachem Cupramine is the most reliable — dose to 0.5 ppm and maintain for 30 days. Test copper level daily with a copper test kit.', 'Alternative — Hyposalinity: lower QT salinity to 1.009 SG (15 ppt) over 48 hours, hold for 4-6 weeks. Do NOT do this in the main tank — it will kill corals and most inverts.', 'Heat treatment (up to 30°C/86°F) can help as a supportive measure but is not curative on its own for marine ich'],
    prevention: 'Quarantine ALL new fish in a fish-only QT for 6 weeks before adding to the display tank. This is the only reliable prevention.',
    search: 'marine+ich+cryptocaryon+saltwater+fish+treatment'
  },
  marine_velvet: {
    type:'salt',
    name: 'Marine Velvet (Amyloodinium)',
    symptom_tag: 'Fine gold or rust dust on body, rapid gilling — spreads in days',
    symptoms: ['Fine gold, rust, or yellow dust on skin — most visible on the head and near the gills', 'Extremely rapid gill movement, gasping at the surface', 'Fish rubs against rocks', 'Lethargy, refusal to eat', 'Can kill fish within 2-5 days if untreated — far faster than marine ich'],
    causes: 'Amyloodinium ocellatum — a highly contagious dinoflagellate parasite. Even more virulent than marine ich. Can wipe out an entire tank rapidly.',
    treatment: ['Act immediately — marine velvet kills fast', 'Remove ALL fish to a quarantine tank. The display tank must be fish-free for at least 4-6 weeks', 'Copper treatment (Seachem Cupramine at 0.5 ppm) is the most effective treatment — maintain for the full 30-day course', 'Dim or cover the QT — Amyloodinium is photosynthetic; darkness slows reproduction', 'Do NOT use freshwater dips as a sole treatment — they provide temporary relief but do not cure the infection', 'Increase oxygenation in the QT — velvet causes severe gill damage'],
    prevention: 'Quarantine all new fish for 6 weeks. Velvet is so fast-killing that prevention is essential — once it appears in a display tank, all fish are at risk.',
    search: 'marine+velvet+amyloodinium+saltwater+fish+treatment'
  },
  brooklynella: {
    type:'salt',
    name: 'Brooklynella (Clownfish Disease)',
    symptom_tag: 'Grey mucus shedding, rapid gilling, lethargy — mainly in clownfish',
    symptoms: ['Grey or white mucus or tissue sloughing off the body', 'Rapid, laboured breathing', 'Fish hangs near the surface or at the top of the tank', 'Lethargy, refusal to eat', 'Most common in clownfish, but can affect other reef fish', 'Progression is very rapid — fish can die within 24-48 hours without treatment'],
    causes: 'Brooklynella hostilis — a ciliate protozoan that damages the gills and skin. Much more common in clownfish than other species. Often introduced on wild-caught clownfish.',
    treatment: ['Act within hours — Brooklynella is extremely fast-killing', 'Formalin bath: the most effective immediate treatment. Use 37% formalin at 1 ml per 4.5 L of water for a 60-minute bath, with heavy aeration. Observe fish closely and remove immediately if they show extreme distress.', 'Formalin + malachite green (Formalite, Rid-Ich Plus) can be used in a bare-bottom QT for a 14-day treatment course', 'Move fish to a clean QT immediately — good water quality is essential', 'The main tank should be fish-free for 4 weeks to clear the parasite'],
    prevention: 'Quarantine all new clownfish for at least 4 weeks. Buy captive-bred clownfish where possible — they are less likely to carry Brooklynella than wild-caught fish.',
    search: 'brooklynella+clownfish+disease+saltwater+treatment'
  }
};

var PLANT_DISEASE_DATA = {
  yellowing_leaves: {
    name: 'Yellowing Leaves (Chlorosis)',
    symptom_tag: 'leaves turning yellow, especially older or lower leaves',
    causes: [
      'Nitrogen deficiency — the most common cause. Nitrate below 10 ppm limits plant growth.',
      'Iron or micronutrient deficiency — new leaves turn yellow between the veins (interveinal chlorosis).',
      'CO2 deficiency in high-light tanks — plants cannot photosynthesise efficiently without carbon.',
      'Natural die-off — old leaves turning yellow at the base is normal; trim and do not worry.',
      'Root-bound or exhausted substrate — cannot deliver nutrients to plant roots.'
    ],
    fix: [
      'Test nitrate — if below 10 ppm, dose a nitrogen-rich fertiliser or increase feeding slightly.',
      'Dose a comprehensive liquid fertiliser with iron and micronutrients (e.g. Easy Green, ThriveC).',
      'If running high light without CO2, lower the light period to 6 hours or add CO2.',
      'Trim yellowing leaves — they will not recover and decaying matter raises ammonia.',
      'Add root tabs around heavy root feeders (Amazon sword, cryptocoryne, water lilies).'
    ],
    prevention: 'Maintain nitrate at 10-30 ppm with regular fertilisation. Match light level to CO2 and nutrient dosing.',
    risk_factors: ['low_nitrate', 'no_co2']
  },
  pale_new_growth: {
    name: 'Pale or Stunted New Growth',
    symptom_tag: 'new leaves coming in pale, small, or deformed',
    causes: [
      'Iron or micronutrient deficiency — iron is the first nutrient to run low in fast-growing tanks.',
      'CO2 deficiency — insufficient carbon limits cell growth even when other nutrients are present.',
      'Insufficient light — the plant cannot photosynthesise enough to fuel new growth.',
      'Potassium deficiency — pale, pin-hole damage appearing on newer leaves.'
    ],
    fix: [
      'Dose a chelated iron supplement or a comprehensive liquid fertiliser.',
      'Increase CO2 supply, or add pressurised CO2 if running medium-to-high light plants.',
      'Check light duration — aim for 7-9 hours per day for most planted tanks.',
      'Add a potassium supplement if other deficiencies have been ruled out.'
    ],
    prevention: 'Regular balanced fertilisation and CO2 supply matched to your light intensity.',
    risk_factors: ['no_co2']
  },
  holes_in_leaves: {
    name: 'Holes in Leaves',
    symptom_tag: 'small pinholes or large holes appearing in the middle of leaves',
    causes: [
      'Potassium deficiency — small holes or pinholes forming on older leaves.',
      'Calcium or magnesium deficiency — GH below 4 leads to cell wall breakdown.',
      'Snail damage — ramshorn or bladder snails nibble holes in soft-leaved plants.',
      'Fish nibbling — some cichlids, goldfish, or barbs tear leaf tissue.'
    ],
    fix: [
      'Dose a potassium supplement or a K-heavy fertiliser.',
      'Raise GH to at least 4-6 dGH using calcium and magnesium (crushed coral or a remineraliser).',
      'Check for snails at night with a torch — reduce population if excessive.',
      'Trim damaged leaves to prevent rot and improve water quality.'
    ],
    prevention: 'Keep GH above 4. Include potassium in your regular fertiliser regime.',
    risk_factors: ['low_gh']
  },
  brown_leaf_edges: {
    name: 'Brown or Crispy Leaf Edges',
    symptom_tag: 'leaf margins turning brown, black, or crispy',
    causes: [
      'Potassium deficiency — browning and crisping edges on older leaves.',
      'Very hard water or high TDS — excess dissolved minerals can cause edge burn in sensitive plants.',
      'Natural end of leaf lifespan — older leaves die back from the tips first.',
      'Physical damage from strong flow, decorations, or tank mates.'
    ],
    fix: [
      'Dose potassium (K2SO4 or a combined fertiliser with potassium).',
      'If TDS is above 400 ppm, do a larger water change to dilute minerals.',
      'Trim brown edges or the whole leaf — they will not recover.',
      'Reposition the plant away from direct high-flow outlets if physical damage is the cause.'
    ],
    prevention: 'Regular potassium dosing as part of a balanced fertiliser programme.',
    risk_factors: ['high_tds', 'high_gh']
  },
  plant_melting: {
    name: 'Plant Melting',
    symptom_tag: 'leaves rapidly dissolving, turning transparent, or falling apart',
    causes: [
      'Transplant shock — very common with cryptocoryne, which melt when moved or when water parameters change.',
      'Emersed to submersed transition — plants grown above water in nurseries need to regrow aquatic-form leaves.',
      'Sudden parameter shift — a change in pH, hardness, or temperature can trigger melting.',
      'Root damage during planting — bruised roots cannot absorb nutrients temporarily.'
    ],
    fix: [
      'Do not remove the plant — the roots are usually fine. New leaves will regrow within 2-4 weeks.',
      'Trim all melted leaves cleanly to prevent ammonia spikes from decaying matter.',
      'Keep parameters stable — avoid large water changes or sudden shifts during recovery.',
      'Let the plant acclimatise; do not dose aggressively while it is stressed.'
    ],
    prevention: 'Acclimate new plants slowly. Once crypts are established, avoid moving them as they hate disturbance.',
    risk_factors: []
  },
  algae_on_leaves: {
    name: 'Algae Coating Leaves',
    symptom_tag: 'green, brown, or black coating covering plant leaf surfaces',
    causes: [
      'Slow-growing plants unable to compete with algae for nutrients.',
      'Excess light combined with high nitrate or phosphate — algae thrives in this imbalance.',
      'Too few plants — not enough plant mass to absorb available nutrients before algae does.',
      'Low CO2 — plants grow slowly and algae takes the opportunity.'
    ],
    fix: [
      'Add fast-growing stem plants to absorb excess nutrients (hornwort, hygrophila, water sprite).',
      'Reduce light period by 1-2 hours and observe for 2 weeks.',
      'Add algae-grazing livestock: nerite snails, amano shrimp, otocinclus.',
      'Wipe affected leaves gently with a soft cloth during water changes.',
      'Improve CO2 supply to help plants outcompete algae for nutrients.'
    ],
    prevention: 'Balance light, CO2, and nutrients. A dense plant load absorbs nutrients before algae can use them.',
    risk_factors: ['high_nitrate']
  },
  black_spots_fuzz: {
    name: 'Black Spots or Fuzz on Leaves',
    symptom_tag: 'dark tufts or spots growing on leaf edges or surfaces',
    causes: [
      'Black Beard Algae (BBA) on plant surfaces — triggered by CO2 fluctuation or low CO2.',
      'Staghorn algae — grey-green branching fuzz on slow-growing leaves, same cause as BBA.',
      'Potassium deficiency — small dark necrotic spots on leaf tissue (not fuzzy — smooth and dead).'
    ],
    fix: [
      'Spot-dose affected leaves with liquid carbon (Flourish Excel, Easy Carbon) directly on BBA.',
      'Stabilise CO2 — BBA thrives on CO2 fluctuation; inconsistent injection is a very common cause.',
      'Raise CO2 levels if they are too low for your light level.',
      'Trim heavily affected leaves and remove from the tank immediately to prevent spread.',
      'Dose potassium if the spots are smooth and necrotic (not fuzzy algae).'
    ],
    prevention: 'Stable and sufficient CO2, consistent light schedule. Avoid turning CO2 on and off mid-day.',
    risk_factors: ['co2_fluctuation']
  },
  root_rot: {
    name: 'Root Rot / Stem Base Rot',
    symptom_tag: 'brown mushy roots, stem base collapsing at the substrate line',
    causes: [
      'Anaerobic substrate — compacted or very fine substrate with no flow creates a toxic, low-oxygen zone.',
      'High ammonia — ammonia stress weakens root tissue and encourages bacterial rot.',
      'Crown buried too deep — burying the growing tip of rosette plants (crypts, swords) smothers them.',
      'Overfeeding — excess organic matter accumulates in the substrate and fuels bacterial rot.'
    ],
    fix: [
      'Gently stir the top layer of substrate (not too deep) to release trapped gases.',
      'Trim rotted roots and replant the healthy crown slightly higher in the substrate.',
      'Siphon uneaten food from the substrate during water changes and reduce feeding.',
      'Add Malaysian trumpet snails — they burrow naturally and aerate the substrate.',
      'Do water changes to bring ammonia back to zero.'
    ],
    prevention: 'Keep substrate loose. Do not plant crowns below the substrate surface. Keep ammonia at 0 ppm.',
    risk_factors: ['high_ammonia']
  }
};

// ===== RECOMMENDATIONS =====
// ===== FOOD RECOMMENDATIONS =====
var DIET_MAP = {
  // Bottom feeders
  corydoras:'bottom', panda_corydoras:'bottom', pygmy_corydoras:'nano_bottom',
  sterbai_corydoras:'bottom', peppered_corydoras:'bottom',
  kuhli_loach:'bottom', clown_loach:'bottom',
  // Algae eaters
  otocinclus:'algae', hillstream_loach:'algae',
  bristlenose_pleco:'algae', rubber_lip_pleco:'algae', sailfin_pleco:'algae',
  // Carnivores
  betta:'carnivore', discus:'carnivore', oscar:'carnivore',
  convict_cichlid:'carnivore',
  firemouth_cichlid:'carnivore', african_cichlid:'carnivore',
  peacock_cichlid:'carnivore', ram_cichlid:'carnivore',
  dwarf_puffer:'carnivore',
  // Livebearers — benefit from spirulina
  guppy:'livebearer', molly:'livebearer', platy:'livebearer',
  swordtail:'livebearer', endlers_livebearer:'livebearer',
  // Nano fish — need micro-sized food
  ember_tetra:'nano', chili_rasbora:'nano', celestial_pearl_danio:'nano',
  sparkling_gourami:'nano', scarlet_badis:'nano',
  // Cold-water / goldfish
  goldfish:'goldfish', white_cloud_minnow:'coldwater',
  // Filter feeders
  bamboo_shrimp:'filter_feed',
  // Frogs
  african_dwarf_frog:'frog'
};
var FOOD_INFO = {
  flake:       {name:'Quality flake food',                  desc:'Daily staple for surface and mid-water community fish.',                  cat:'daily'},
  nano_pellet: {name:'Micro/nano pellets',                  desc:'Tiny pellets for small-mouthed fish — regular flakes are too large.',    cat:'daily'},
  sinking:     {name:'Sinking catfish pellets or wafers',   desc:'Sink to the bottom for corydoras, loaches, and other bottom feeders.',   cat:'daily'},
  algae_wafer: {name:'Algae wafers',                        desc:'Pressed algae discs for otocinclus, plecos, snails, and algae grazers.', cat:'daily'},
  carnivore_p: {name:'Carnivore / betta pellets',           desc:'High-protein pellets for bettas, cichlids, and predatory fish.',         cat:'daily'},
  spirulina:   {name:'Spirulina flakes',                    desc:'Plant-based supplement for livebearers, herbivores, and snails.',        cat:'supplement'},
  shrimp_food: {name:'Shrimp-specific pellets',             desc:'Micro pellets formulated for shrimp (e.g. Hikari Shrimp Cuisine).',     cat:'daily'},
  calcium:     {name:'Calcium supplement or cuttlebone',    desc:'Essential for shell and exoskeleton health in snails, shrimp, and crayfish.', cat:'supplement'},
  blanched_veg:{name:'Blanched vegetables',                 desc:'Zucchini, spinach, or cucumber — vital dietary variety for shrimp, snails, and crayfish.', cat:'supplement'},
  bloodworm:   {name:'Frozen/freeze-dried bloodworms',      desc:'Protein-rich treat for most fish, crayfish, and frogs. Alternate with brine shrimp for variety.', cat:'treat'},
  brine_shrimp:{name:'Frozen/freeze-dried brine shrimp',    desc:'Variety treat when bloodworms are not available.',                      cat:'treat'},
  powder_food: {name:'Powdered food or phytoplankton',      desc:'Fine enough to stay suspended — essential for filter-feeding bamboo shrimp.', cat:'daily'},
  goldfish_f:  {name:'Goldfish flakes or pellets',          desc:'Low-protein, high-carb formulation specific to goldfish. Add blanched peas weekly.', cat:'daily'},
  frog_pellet: {name:'Sinking bloodworm pellets',           desc:'Small sinking pellets sized for African dwarf frogs — they cannot reach surface food.', cat:'daily'}
};

async function handle_ref_all(request, env) {
  return json_r({sp:SP, sp_salt:SP_SALT, pl:PL, group_pos:GROUP_POS, fert:FERT,
    algae:ALGAE_DATA, dis:DISEASE_DATA, pldis:PLANT_DISEASE_DATA,
    diet:DIET_MAP, food:FOOD_INFO});
}

// ===== SERVER-SIDE BUSINESS LOGIC =====
function get_water_s(tid, ud) {
  return (ud.water||[]).filter(function(x){return x.tank_id===tid;}).sort(function(a,b){return a.date<b.date?-1:1;});
}
function last_r_s(tid, ud) { var w=get_water_s(tid,ud); return w.length?w[w.length-1]:null; }
function get_sp_s(ud) { return Object.assign({},SP,(ud&&ud.custom_sp)?ud.custom_sp:{}); }
function calc_substrate_liters_s(tid, ud) {
  return (ud.equip||[]).filter(function(e){return e.tank_id===tid&&e.type==='Substrate';})
    .reduce(function(sum,e){return sum+((e.config&&e.config.substrate_liters)||0);},0);
}
function calc_plant_score_s(tid, ud) {
  var score=0;
  (ud.plants||[]).filter(function(p){return p.tank_id===tid;}).forEach(function(p){
    var pl=PL[p.plant_id]; var abs=pl?(pl.nitrate_abs||'medium'):'medium';
    score+=abs==='very_high'?3:abs==='high'?2:abs==='low'?0.5:1;
  });
  return score;
}
function calc_bioload_s(tid, ud) {
  var sp_all=get_sp_s(ud), total=0;
  (ud.stock||[]).filter(function(x){return x.tank_id===tid;}).forEach(function(s){
    var sp=sp_all[s.species_id]; if(sp) total+=(sp.bioload||2)*s.qty*(sp.inv?0.3:1);
  });
  return Math.round(total);
}
function calc_space_score_s(tid, ud) {
  var sp_all=get_sp_s(ud), total=0;
  var qty_by_sp_s={};
  (ud.stock||[]).filter(function(x){return x.tank_id===tid&&!x.preview;})
    .forEach(function(s){qty_by_sp_s[s.species_id]=(qty_by_sp_s[s.species_id]||0)+s.qty;});
  Object.keys(qty_by_sp_s).forEach(function(sp_id){
    var sp=sp_all[sp_id]; if(!sp||sp.inv) return;
    var qty=qty_by_sp_s[sp_id];
    var sz=sp.size_in||2;
    var act_mult=sp.activity==='high'?1.4:sp.activity==='low'?0.7:1.0;
    var ter_mult=sp.territorial?1.3:1.0;
    var school_mult=(sp.min_fish&&qty>=sp.min_fish)?0.8:1.0;
    var gal=sz<=1.0?0.5:sz<=1.5?0.75:sz<=3?sz*1.0:sz<=6?sz*1.5:sz*2.5;
    total+=Math.max(gal*act_mult*ter_mult*school_mult*qty, sp.min_gal||0);
  });
  return Math.round(total*10)/10;
}
function get_zone_mult_s(tid, ud) {
  var sp_all=get_sp_s(ud), zones={};
  (ud.stock||[]).filter(function(x){return x.tank_id===tid&&!x.preview;}).forEach(function(s){
    var sp=sp_all[s.species_id]; if(!sp||sp.inv) return;
    var z=sp.zone||'mid';
    if(z==='surface'||z==='mid'||z==='bottom') zones[z]=true;
  });
  var zc=Object.keys(zones).length;
  return zc>=3?1.3:zc===2?1.15:1.0;
}
function calc_footprint_ratio_s(tid, ud) {
  var tank=(ud.tanks||[]).find(function(t){return t.id===tid;}); if(!tank) return null;
  var len=tank.length_cm, wid=tank.width_cm;
  if(!len||!wid) return null;
  var fp=(len/2.54)*(wid/2.54); // sq inches
  var sp_all=get_sp_s(ud), zone_demand={surface:0,mid:0,bottom:0};
  (ud.stock||[]).filter(function(x){return x.tank_id===tid&&!x.preview;}).forEach(function(s){
    var sp=sp_all[s.species_id]; if(!sp||sp.inv) return;
    var sz=sp.size_in||2;
    var act_mult=sp.activity==='high'?1.4:sp.activity==='low'?0.7:1.0;
    var demand=sz*sz*act_mult*s.qty;
    var z=sp.zone||'mid';
    if(z==='all'){zone_demand.surface+=demand/3;zone_demand.mid+=demand/3;zone_demand.bottom+=demand/3;}
    else zone_demand[z]=(zone_demand[z]||0)+demand;
  });
  var zone_cap={surface:fp*0.25,mid:fp*0.50,bottom:fp*0.25};
  var max_ratio=0;
  ['surface','mid','bottom'].forEach(function(z){
    if(zone_demand[z]>0) max_ratio=Math.max(max_ratio,zone_demand[z]/zone_cap[z]);
  });
  return Math.round(max_ratio*100)/100;
}
function get_filter_mult_s(tid, ud) {
  var tank=(ud.tanks||[]).find(function(t){return t.id===tid;}); if(!tank||!tank.gallons) return 1.0;
  var filters=(ud.equip||[]).filter(function(x){return x.tank_id===tid&&x.type==='Filter'&&x.config&&x.config.flow_gph>0;});
  if(!filters.length) return 1.0;
  var gph=0; filters.forEach(function(f){gph+=(f.config.flow_gph||0);});
  var turn=gph/tank.gallons; return turn<4?0.85:turn>6?1.1:1.0;
}
function get_light_hours_s(tid, ud) {
  var h=0;
  (ud.equip||[]).filter(function(x){return x.tank_id===tid&&x.type==='Light';})
    .forEach(function(l){if(l.config&&l.config.hours>h)h=l.config.hours;});
  return h;
}
function get_co2_info_s(tid, ud) {
  var co2=(ud.equip||[]).filter(function(x){return x.tank_id===tid&&x.type==='CO2 System';});
  if(!co2.length) return null;
  var cfg=co2[0].config||{}; return {type:cfg.co2_type||'CO2',hours:cfg.hours||0,bps:cfg.bps||0};
}
function max_bioload_s(gallons, plant_score, substrate_liters) {
  var sub_gal=(substrate_liters||0)/3.78541;
  var eff_gal=Math.max(1,gallons-sub_gal);
  var mult=plant_score>=10?1.4:plant_score>=6?1.3:plant_score>=3?1.2:plant_score>=1?1.1:1.0;
  return Math.max(1,Math.round(eff_gal*1.5*mult));
}
function calc_uia_s(tan, ph, temp_f) {
  if(tan===null||ph===null) return null;
  var temp_c=temp_f!==null?(temp_f-32)*5/9:25;
  var pka=0.09018+2729.92/(temp_c+273.15);
  var frac=1/(1+Math.pow(10,pka-ph));
  return Math.round(tan*frac*1000)/1000;
}
function cycle_status_s(tid, ud) {
  var entries=get_water_s(tid,ud);
  var tank=(ud.tanks||[]).find(function(t){return t.id===tid;})||{};
  var chk=tank.setup_chk||{};
  var has_fish=(ud.stock||[]).filter(function(s){return s.tank_id===tid;}).length>0;
  var is_soil_start=tank.startup_method==='dark'||tank.startup_method==='dry';
  var has_source=has_fish||chk.cycle_src||is_soil_start;
  if(!entries.length){
    if(!has_source) return {phase:0,pct:5,label:'Not started',color:'#9ca3af',test_freq:null,desc:'Add an ammonia source (pure ammonia, fish food, or a few hardy starter fish) and log your first water test to begin tracking.'};
    return {phase:0,pct:15,label:'Cycling',color:'#4db8d4',test_freq:2,desc:'Ammonia source detected (fish or manual). Log your first water test to start tracking cycle progress.'};
  }
  var last=entries[entries.length-1];
  var nh3=last.ammonia,no2=last.nitrite,no3=last.nitrate;
  if(nh3===null&&no2===null) return {phase:0,pct:10,label:'Monitoring',color:'#9ca3af',test_freq:3,desc:'Log ammonia and nitrite readings to track cycle progress.'};
  if(nh3!==null&&nh3<=0.25&&no2!==null&&no2<=0.25&&no3!==null&&no3>0) return {phase:4,pct:100,label:'Cycle complete!',color:'#3ab87a',test_freq:null,desc:'NH3 and NO2 are at 0 ppm, nitrate detected. Your tank is ready. Add fish slowly — 2-3 at a time, wait 1-2 weeks between additions.'};
  var prior=entries.slice(0,entries.length-1);
  var had_no2_spike=prior.some(function(e){return e.nitrite!==null&&e.nitrite>0;});
  var had_nh3_spike=entries.some(function(e){return e.ammonia!==null&&e.ammonia>0;});
  var no2_clear=no2!==null&&no2<=0.25;
  var nh3_clear=had_nh3_spike?(nh3!==null&&nh3<=0.25):true;
  if(had_no2_spike&&no2_clear&&nh3_clear) return {phase:4,pct:100,label:'Cycle complete!',color:'#3ab87a',test_freq:null,desc:'Nitrite spike detected in your history and now resolved — this is the classic cycle pattern. Test and log nitrate to confirm it is building up. Do a 30-50% water change before adding your first fish.'};
  if(nh3!==null&&nh3<=0.5&&no2!==null&&no2>0) return {phase:3,pct:75,label:'Almost there',color:'#e8a838',test_freq:2,desc:'Ammonia is falling and nitrite-eating bacteria are multiplying. Keep testing every 2-3 days. 1-2 more weeks typically.'};
  if(no2!==null&&no2>0) return {phase:2,pct:50,label:'Nitrite spike',color:'#e05252',test_freq:2,desc:'Ammonia-eating bacteria are established. Nitrite-eating bacteria are growing now. Both are still toxic — do not add fish. Avoid large water changes.'};
  if(nh3!==null&&nh3>0) return {phase:1,pct:25,label:'Ammonia spike',color:'#e8a838',test_freq:2,desc:'Beneficial bacteria are starting to colonise the filter. This is normal. Do NOT do water changes yet. Test every 2-3 days and wait.'};
  return {phase:0,pct:10,label:'Monitoring',color:'#9ca3af',test_freq:3,desc:'Keep logging water tests to track cycle progress.'};
}
function get_param_alerts_s(tid, ud) {
  var entries=get_water_s(tid,ud);
  if(entries.length<2) return [];
  var alerts=[];
  var last3=entries.slice(-3), last=last3[last3.length-1], prev=last3[last3.length-2];
  var tank=(ud.tanks||[]).find(function(t){return t.id===tid;});
  var cyc=tank?cycle_status_s(tid,ud):null;
  var cycling_active=tank&&!tank.cycled&&cyc&&cyc.phase>=1&&cyc.phase<4;
  var has_fish=(ud.stock||[]).filter(function(s){return s.tank_id===tid&&!s.preview;}).length>0;
  if(last.ammonia!==null&&last.ammonia>0&&prev.ammonia!==null&&prev.ammonia>0){
    if(!cycling_active) alerts.push({param:'Ammonia',level:'danger',msg:'Ammonia TAN has been elevated across multiple tests ('+prev.ammonia+' ppm → '+last.ammonia+' ppm). Do a 25-50% water change immediately and recheck in 24h.'});
    else if(has_fish&&last.ammonia>2) alerts.push({param:'Ammonia',level:'warn',msg:'Ammonia TAN is '+last.ammonia+' ppm during a fish-in cycle. Do a 20-30% partial water change to bring it below 2 ppm — leave some for bacteria. Avoid full water changes during cycling.'});
  }
  var last_uia=calc_uia_s(last.ammonia,last.ph,last.temp_f);
  var uia_note=(last.temp_f===null||last.temp_f===undefined)?' (temperature not logged — assumed 25°C)':'';
  if(last_uia!==null&&last_uia>=0.05&&(!cycling_active||has_fish)) alerts.push({param:'Ammonia (UIA)',level:'danger',msg:'Un-ionized ammonia (UIA) is '+last_uia+' ppm — above the toxic threshold of 0.05 ppm'+uia_note+'. Even if TAN looks moderate, UIA at this pH and temperature is lethal. Do an immediate water change and lower pH slightly.'});
  else if(last_uia!==null&&last_uia>=0.02&&!cycling_active) alerts.push({param:'Ammonia (UIA)',level:'warn',msg:'Un-ionized ammonia (UIA) is '+last_uia+' ppm — approaching the danger threshold of 0.05 ppm'+uia_note+'. Monitor closely and be ready for a water change.'});
  if(last.nitrite!==null&&last.nitrite>0&&prev.nitrite!==null&&prev.nitrite>0){
    if(cycling_active) alerts.push({param:'Nitrite',level:'warn',msg:'Nitrite spike is ongoing — cycling is in progress. Do not add fish yet. Avoid large water changes.'});
    else alerts.push({param:'Nitrite',level:'danger',msg:'Nitrite remains elevated across multiple tests ('+prev.nitrite+' ppm → '+last.nitrite+' ppm). Tank may not be fully cycled. Hold off adding fish.'});
  }
  if(last.nitrate!==null&&last.nitrate>40) alerts.push({param:'Nitrate',level:'warn',msg:'Nitrate is high ('+last.nitrate+' ppm). Do a 25-30% water change to reduce it. Target is below 20 ppm.'});
  if(last.nitrate!==null&&prev.nitrate!==null&&last.nitrate>prev.nitrate+15) alerts.push({param:'Nitrate',level:'warn',msg:'Nitrate rising fast ('+prev.nitrate+' → '+last.nitrate+' ppm). Consider increasing water change frequency.'});
  if(last.ph!==null&&prev.ph!==null&&prev.ph-last.ph>=0.3){
    var has_co2_a=last.co2_on===true;
    if(has_co2_a) alerts.push({param:'pH',level:'warn',msg:'pH dropped '+((prev.ph-last.ph).toFixed(2))+' units between tests ('+prev.ph+' → '+last.ph+'). With CO2 running this can be a normal lights-on swing &mdash; if readings were taken at different times of day, the drop may not be a problem. If both readings were taken at the same time, check CO2 rate and KH buffering.'});
    else alerts.push({param:'pH',level:'warn',msg:'pH dropped '+((prev.ph-last.ph).toFixed(2))+' units between tests ('+prev.ph+' → '+last.ph+'). Sudden pH swings stress fish. Check buffering capacity (KH).'});
  }
  if(last.kh!==null&&last.kh<1) alerts.push({param:'KH',level:'danger',msg:'KH is critically low ('+last.kh+' dKH) — pH buffering is nearly gone. A pH crash can happen overnight. Add crushed coral to the filter immediately.'});
  else if(last.kh!==null&&last.kh<3) alerts.push({param:'KH',level:'warn',msg:'KH is low ('+last.kh+' dKH). pH stability is at risk. Add crushed coral or use a carbonate buffer to raise it gradually.'});
  else if(last.kh!==null&&prev.kh!==null&&prev.kh-last.kh>=1) alerts.push({param:'KH',level:'warn',msg:'KH dropped '+((prev.kh-last.kh).toFixed(1))+' dKH between tests ('+prev.kh+' → '+last.kh+' dKH). Falling KH means buffering is being consumed. Watch for pH swings.'});
  if(last.temp_f!==null&&prev.temp_f!==null&&Math.abs(last.temp_f-prev.temp_f)>=4){
    var dt=function(f){return Math.round((f-32)*5/9*10)/10;};
    alerts.push({param:'Temperature',level:'warn',msg:'Temperature changed '+Math.abs(dt(last.temp_f)-dt(prev.temp_f)).toFixed(1)+'°C between tests ('+dt(prev.temp_f)+' → '+dt(last.temp_f)+'°C). Rapid swings cause stress and disease.'});
  }
  var salt_tank=tank&&(tank.tank_type||'fresh')==='salt';
  if(salt_tank&&last.salinity!==null&&last.salinity!==undefined){
    if(last.salinity<30||last.salinity>38) alerts.push({param:'Salinity',level:'danger',msg:'Salinity is '+last.salinity+' ppt — critically out of range (safe: 33-36 ppt). Correct slowly: top off with RODI water to lower, or add pre-mixed salt water to raise. Never change salinity by more than 1-2 ppt per day.'});
    else if(last.salinity<33||last.salinity>36) alerts.push({param:'Salinity',level:'warn',msg:'Salinity is '+last.salinity+' ppt — outside the ideal range of 33-36 ppt. Top off with RODI water only to lower; add pre-mixed salt water to raise. Adjust gradually.'});
  }
  return alerts;
}
function get_water_recs_s(lr, tid, ud) {
  if(!lr) return [];
  var recs=[];
  var uia=calc_uia_s(lr.ammonia,lr.ph,lr.temp_f);
  var uia_assumed=lr.temp_f===null||lr.temp_f===undefined;
  var tank=(ud.tanks||[]).find(function(t){return t.id===tid;});
  var cyc=tank?cycle_status_s(tid,ud):null;
  var cycling_active=tank&&!tank.cycled&&cyc&&cyc.phase>=1&&cyc.phase<4;
  var has_fish=(ud.stock||[]).filter(function(s){return s.tank_id===tid&&!s.preview;}).length>0;
  if(lr.ammonia!==null&&lr.ammonia>0){
    if(cycling_active){if(has_fish&&lr.ammonia>2) recs.push({level:'warn',param:'Ammonia TAN',msg:'Ammonia is high for a fish-in cycle. Do a <strong>20&ndash;30% partial water change</strong> to bring it below 2 ppm &mdash; but no lower, as bacteria still need ammonia to eat. Avoid full water changes during cycling.'});}
    else recs.push({level:'danger',param:'Ammonia TAN',msg:'Do a 25&ndash;50% water change immediately. Check for dead fish, uneaten food, or overcrowding. Increase surface aeration. Recheck in 24 hours.'});
  }
  if(uia!==null&&uia>=0.05){
    if(cycling_active&&!has_fish){}
    else if(cycling_active&&has_fish) recs.push({level:'danger',param:'Ammonia UIA',msg:'UIA is above the toxic threshold'+(uia_assumed?' (calculated at 25&deg;C default)':'')+'. Do a <strong>20&ndash;30% partial water change</strong> to protect your fish. Do not reduce ammonia to 0 &mdash; leave some for the cycling bacteria.'});
    else recs.push({level:'danger',param:'Ammonia UIA',msg:'Emergency water change now.'+(uia_assumed?' (Calculated at 25&deg;C default &mdash; actual toxicity may differ.)':'')+' At high pH and temperature, even moderate TAN becomes lethal. A partial water change lowers both TAN and pH slightly, reducing UIA immediately.'});
  } else if(uia!==null&&uia>=0.02&&uia<0.05&&!cycling_active) recs.push({level:'warn',param:'Ammonia UIA',msg:'UIA is approaching the danger threshold of 0.05 ppm.'+(uia_assumed?' (Calculated at 25&deg;C default.)':'')+' Monitor closely. A water change now prevents it crossing into toxic territory.'});
  if(lr.nitrite!==null&&lr.nitrite>0){
    if(cycling_active){if(has_fish) recs.push({level:'warn',param:'Nitrite',msg:'Nitrite spike is expected during cycling. To protect fish short-term, add <strong>aquarium salt (1 tsp per gal)</strong> &mdash; it blocks nitrite uptake without disrupting the cycle. Avoid large water changes.'});}
    else recs.push({level:'danger',param:'Nitrite',msg:'Do a 25&ndash;50% water change. Adding aquarium salt (1 tsp per gal) helps fish tolerate nitrite short-term by blocking uptake. Reduce feeding. Tank may still be cycling.'});
  }
  if(lr.nitrate!==null&&lr.nitrate>40) recs.push({level:'danger',param:'Nitrate',msg:'Do a 30&ndash;50% water change to pull nitrate below 20 ppm. Reduce feeding frequency. Adding fast-growing plants (hornwort, water wisteria) consumes nitrate continuously.'});
  else if(lr.nitrate!==null&&lr.nitrate>20&&!cycling_active) recs.push({level:'warn',param:'Nitrate',msg:'Nitrate is elevated. A 25% water change will help. Consider increasing change frequency or adding plants to keep it under 20 ppm long-term.'});
  var sp_all_r=get_sp_s(ud);
  var has_co2=lr.co2_on===true;
  var inferred_co2_ph=lr.kh!==null&&lr.ph!==null?Math.round(3*lr.kh*Math.pow(10,7-lr.ph)*10)/10:null;
  var ph_handled=false;
  if(lr.ph!==null&&lr.ph<6.0){
    var msg_ph_crit=has_co2
      ? 'pH is critically low ('+lr.ph+'). With your CO2 system running, this is likely CO2-driven'+(inferred_co2_ph!==null?' (inferred CO2: '+inferred_co2_ph+' ppm)':'')+'. Reduce injection rate or shorten CO2 on-time immediately &mdash; do not add buffer until CO2 is under control, as the two will fight and cause instability. If CO2 is already off, raise KH to improve buffering.'
      : 'pH is critically low. Add crushed coral to the filter or substrate &mdash; it buffers slowly and safely. Avoid liquid pH-up; it causes dangerous swings. Max safe change: 0.2 units per day.';
    recs.push({level:'danger',param:'pH',msg:msg_ph_crit}); ph_handled=true;
  }
  else if(lr.ph!==null&&lr.ph<6.5){
    var msg_ph_low=has_co2
      ? 'pH is slightly low ('+lr.ph+'). With a CO2 system this may be intentional &mdash; many planted tanks target pH 6.5&ndash;6.8'+(inferred_co2_ph!==null?', giving ~'+inferred_co2_ph+' ppm CO2':'')+'. If CO2 is in the 15&ndash;30 ppm range and fish are behaving normally, no action needed. If pH is drifting lower over time, check KH &mdash; low buffering means CO2 can push pH below safe levels overnight.'
      : 'pH is slightly low. Add crushed coral or aragonite to buffer naturally. Check KH &mdash; if KH is near zero, pH will keep crashing. Driftwood in the tank also contributes to acidity.';
    recs.push({level:'warn',param:'pH',msg:msg_ph_low}); ph_handled=true;
  }
  else if(lr.ph!==null&&lr.ph>8.0){ recs.push({level:'danger',param:'pH',msg:'pH is very high. Mix in RO or distilled water during water changes to dilute. Driftwood and Indian almond leaves lower pH gradually. Avoid chemical pH-down &mdash; it causes instability.'}); ph_handled=true; }
  else if(lr.ph!==null&&lr.ph>7.5){ recs.push({level:'warn',param:'pH',msg:'pH is slightly high. Driftwood or peat moss in the filter will lower it gradually. Indian almond leaves also help and are safe for all fish.'}); ph_handled=true; }
  if(!ph_handled&&lr.ph!==null){
    var ph_min_req=-Infinity, ph_max_req=Infinity;
    (ud.stock||[]).filter(function(x){return x.tank_id===tid&&!x.preview;}).forEach(function(s){
      var sp=sp_all_r[s.species_id]; if(!sp) return;
      ph_min_req=Math.max(ph_min_req,sp.pmin||0);
      ph_max_req=Math.min(ph_max_req,sp.pmax||14);
    });
    if(ph_min_req===-Infinity) ph_min_req=null;
    if(ph_max_req===Infinity) ph_max_req=null;
    if(ph_min_req!==null&&lr.ph<ph_min_req)
      recs.push({level:'warn',param:'pH',msg:'pH ('+lr.ph+') is below the minimum required by your fish ('+ph_min_req+'). Add crushed coral or aragonite to raise it gradually &mdash; no more than 0.2 units per day. Check KH: low buffering causes pH to drift back down.'});
    else if(ph_max_req!==null&&lr.ph>ph_max_req)
      recs.push({level:'warn',param:'pH',msg:'pH ('+lr.ph+') is above the maximum your fish prefer ('+ph_max_req+'). Driftwood, Indian almond leaves, or peat moss in the filter will lower it gradually. Avoid chemical pH-down &mdash; it causes instability.'});
  }
  var gh_min_req=-Infinity, gh_max_req=Infinity;
  (ud.stock||[]).filter(function(x){return x.tank_id===tid&&!x.preview;}).forEach(function(s){
    var sp=sp_all_r[s.species_id]; if(!sp) return;
    gh_min_req=Math.max(gh_min_req,sp.gmin||0);
    gh_max_req=Math.min(gh_max_req,sp.gmax||30);
  });
  if(gh_min_req===-Infinity) gh_min_req=null;
  if(gh_max_req===Infinity) gh_max_req=null;
  if(lr.gh!==null&&lr.gh<2){
    var gh_target=gh_min_req!==null?Math.max(4,gh_min_req):4;
    var gh_need=gh_target-lr.gh, vol_l=tank?Math.round(tank.gallons*3.78541):0;
    var eq_g=vol_l>0?Math.round(gh_need*vol_l*0.0667*10)/10:0;
    var eq_tsp=vol_l>0?Math.round(eq_g/5.3*10)/10:0;
    var dose_gh_d=vol_l>0?' To reach '+gh_target+' dGH in your tank ('+vol_l+' L): dissolve <strong>'+eq_g+' g (~'+eq_tsp+' tsp) of Seachem Equilibrium</strong> in a cup of tank water and pour in slowly. Do not raise more than 2 dGH per day &mdash; split across multiple sessions if needed.':'';
    recs.push({level:'danger',param:'Hardness (GH)',msg:'Water is critically soft ('+lr.gh+' dGH). Osmotic stress will affect fish health.'+dose_gh_d+' Crushed coral or Wonder Shells raise GH passively as a longer-term fix.'});
  }
  else if(lr.gh!==null&&lr.gh<4){
    var gh_target=gh_min_req!==null?Math.max(4,gh_min_req):4;
    var gh_need=gh_target-lr.gh, vol_l=tank?Math.round(tank.gallons*3.78541):0;
    var eq_g=vol_l>0?Math.round(gh_need*vol_l*0.0667*10)/10:0;
    var eq_tsp=vol_l>0?Math.round(eq_g/5.3*10)/10:0;
    var dose_gh_w=vol_l>0?' For your tank ('+vol_l+' L): dissolve <strong>'+eq_g+' g (~'+eq_tsp+' tsp) of Seachem Equilibrium</strong> in a cup of tank water and add slowly. Raise no more than 2 dGH per day.':'';
    recs.push({level:'warn',param:'Hardness (GH)',msg:'GH is slightly low ('+lr.gh+' dGH).'+dose_gh_w+' Crushed coral in the filter is a slower but more stable alternative.'});
  }
  else if(lr.gh!==null&&gh_min_req!==null&&lr.gh<gh_min_req){
    var gh_need=gh_min_req-lr.gh, vol_l=tank?Math.round(tank.gallons*3.78541):0;
    var eq_g=vol_l>0?Math.round(gh_need*vol_l*0.0667*10)/10:0;
    var eq_tsp=vol_l>0?Math.round(eq_g/5.3*10)/10:0;
    var dose_gh_f=vol_l>0?' To reach '+gh_min_req+' dGH in your tank ('+vol_l+' L): dissolve <strong>'+eq_g+' g (~'+eq_tsp+' tsp) of Seachem Equilibrium</strong> in a cup of tank water and add slowly. Raise no more than 2 dGH per day.':'';
    recs.push({level:'warn',param:'Hardness (GH)',msg:'GH ('+lr.gh+' dGH) is below what your fish need (minimum '+gh_min_req+' dGH).'+dose_gh_f+' Crushed coral in the filter is a passive long-term option.'});
  }
  else if(lr.gh!==null&&lr.gh>15) recs.push({level:'danger',param:'Hardness (GH)',msg:'Water is very hard. Mix in RO or distilled water during water changes to reduce GH gradually. Peat moss in the filter also softens water over time.'});
  else if(lr.gh!==null&&lr.gh>12) recs.push({level:'warn',param:'Hardness (GH)',msg:'GH is slightly high. Replace a portion of water change volume with RO or distilled water to bring it down slowly.'});
  if(lr.kh!==null&&lr.kh<1){
    var kh_need=3-lr.kh, vol_l=tank?Math.round(tank.gallons*3.78541):0;
    var bs_tsp=vol_l>0?Math.round(kh_need*vol_l*0.005*10)/10:0;
    var dose_kh_d=vol_l>0?' For fast correction: dissolve <strong>'+bs_tsp+' tsp of baking soda (NaHCO&#x2083;)</strong> in a cup of water and add 1/4 tsp at a time over 30 min, retesting between additions. Alternatively, use <strong>Seachem Alkaline Buffer</strong> per label. For long-term stability, add crushed coral to the filter.':'';
    recs.push({level:'danger',param:'KH (Carbonate Hardness)',msg:'KH is critically low &mdash; pH buffering is nearly gone and a crash can happen overnight.'+dose_kh_d+' Retest within 24 hours.'});
  }
  else if(lr.kh!==null&&lr.kh<3){
    var kh_need=3-lr.kh, vol_l=tank?Math.round(tank.gallons*3.78541):0;
    var bs_tsp=vol_l>0?Math.round(kh_need*vol_l*0.005*10)/10:0;
    var dose_kh_w=vol_l>0?' To raise to 3 dKH in your tank ('+vol_l+' L): dissolve <strong>'+bs_tsp+' tsp of baking soda</strong> in tank water and add slowly, or use <strong>Seachem Alkaline Buffer</strong> per label. Raise no more than 1&ndash;2 dKH per day.':'';
    recs.push({level:'warn',param:'KH (Carbonate Hardness)',msg:'KH is low &mdash; buffering capacity is reduced and pH may swing, especially in planted tanks or tanks with CO2.'+dose_kh_w+' Crushed coral in the filter is a stable long-term solution.'});
  }
  else if(lr.kh!==null&&lr.kh>12) recs.push({level:'warn',param:'KH (Carbonate Hardness)',msg:'KH is very high. Most fish tolerate this but it limits CO2 availability in planted tanks. To lower KH, replace part of each water change with RO or distilled water.'});
  if(inferred_co2_ph!==null){
    if(inferred_co2_ph>30)
      recs.push({level:'danger',param:'Dissolved CO2 (inferred)',msg:'Based on your KH ('+lr.kh+' dKH) and pH ('+lr.ph+'), dissolved CO2 is approximately <strong>'+inferred_co2_ph+' ppm</strong> &mdash; above the safe limit of 30 ppm. Fish may gasp at the surface or show laboured breathing. Increase surface agitation immediately to off-gas CO2.'+(has_co2?' Reduce injection rate or shorten CO2 on-time.':'')});
    else if(inferred_co2_ph>20&&!has_co2)
      recs.push({level:'warn',param:'Dissolved CO2 (inferred)',msg:'Based on your KH ('+lr.kh+' dKH) and pH ('+lr.ph+'), dissolved CO2 is approximately <strong>'+inferred_co2_ph+' ppm</strong>. Without an active CO2 system this is higher than expected &mdash; check for poor surface circulation or decomposing organic matter reducing pH.'});
    else if(inferred_co2_ph<5&&has_co2)
      recs.push({level:'warn',param:'Dissolved CO2 (inferred)',msg:'Based on your KH ('+lr.kh+' dKH) and pH ('+lr.ph+'), dissolved CO2 is only approximately <strong>'+inferred_co2_ph+' ppm</strong> despite having a CO2 system. Check diffuser placement, increase bubble rate, or verify the cylinder has gas remaining. Target is 15&ndash;30 ppm for planted tanks.'});
  }
  if(lr.temp_f!==null){
    var tc=Math.round((lr.temp_f-32)*5/9);
    if(tc>30) recs.push({level:'danger',param:'Temperature',msg:'Tank is too hot. Increase surface agitation to boost oxygenation (heat reduces O2). Float a bag of ice, remove the lid, or point a fan at the water surface. Check heater for malfunction.'});
    else if(tc<18) recs.push({level:'danger',param:'Temperature',msg:'Tank is too cold for tropical fish. Check the heater is on and set correctly. Verify the heater wattage is sufficient (roughly 5W per gallon for unheated rooms).'});
  }
  return recs;
}
function get_rec_tasks_s(tid, ud) {
  var tank=(ud.tanks||[]).find(function(t){return t.id===tid;});
  if(!tank) return [];
  var salt=(tank.tank_type||'fresh')==='salt';
  var reef=salt&&tank.salt_subtype==='reef';
  var pl_count=(ud.plants||[]).filter(function(x){return x.tank_id===tid;}).length;
  var filter_mult=get_filter_mult_s(tid,ud);
  var cur_bl=calc_bioload_s(tid,ud);
  var sub_lit_s=calc_substrate_liters_s(tid,ud);
  var max_bl=Math.round(max_bioload_s(tank.gallons,calc_plant_score_s(tid,ud),sub_lit_s)*filter_mult);
  var sp_sc=calc_space_score_s(tid,ud);
  var zone_mult=get_zone_mult_s(tid,ud);
  var sp_cap_s=Math.max(1,(tank.gallons-(sub_lit_s||0)/3.78541)*zone_mult);
  var fp_ratio=calc_footprint_ratio_s(tid,ud);
  var bl_ratio=max_bl>0?cur_bl/max_bl:0;
  var sp_ratio=sp_cap_s>0?sp_sc/sp_cap_s:0;
  var stock_ratio=Math.max(bl_ratio,sp_ratio,fp_ratio||0);
  var recs=[];
  if(sp_ratio>1) recs.push({type:'Stocking',name:'Reduce stocking — swimming space over limit',freq:0,why:'Swimming space '+Math.round(sp_ratio*100)+'% full. Fish are cramped regardless of water quality.'});
  if(fp_ratio!==null&&fp_ratio>1) recs.push({type:'Stocking',name:'Footprint overloaded — fish need more floor/swim area',freq:0,why:'Zone footprint ratio is '+Math.round(fp_ratio*100)+'%. Some zones are physically too crowded for the fish you have.'});
  var wc_freq=stock_ratio>=0.8?3:stock_ratio>=0.5?7:14;
  var wc_why=stock_ratio>=0.8?'High stocking density - frequent changes critical':stock_ratio>=0.5?'Weekly changes maintain water quality':'Light stocking - bi-weekly is fine';
  if(salt) wc_why+=' — Pre-mix replacement water to 1.025 SG (35 ppt) using RODI water and salt mix. Never add dry salt directly to the display tank.';
  recs.push({type:'Water Change',name:'25% Water Change',freq:wc_freq,why:wc_why});
  if(salt) recs.push({type:'Top-Off',name:'ATO / Salinity Top-Off Check',freq:3,why:'Evaporation raises salinity — top off with RODI water only (never saltwater) every 2-3 days or use an ATO.'});
  var fc_freq=stock_ratio>=0.7?14:30;
  recs.push({type:'Filter Clean',name:'Filter Media Rinse',freq:fc_freq,why:'Rinse in tank water (not tap) to preserve beneficial bacteria'});
  var wt_freq=stock_ratio>=0.7?7:14;
  var cyc_stat=cycle_status_s(tid,ud);
  var is_cycling=!tank.cycled&&cyc_stat.phase<4&&cyc_stat.test_freq!==null;
  if(is_cycling) recs.push({type:'Water Test',name:'Cycle Monitoring Test',freq:cyc_stat.test_freq,why:'Tank is cycling — test NH3, NO2, NO3 every '+cyc_stat.test_freq+' days until both read 0 ppm with detectable nitrate'});
  else recs.push({type:'Water Test',name:'Water Parameter Test',freq:wt_freq,why:'Test NH3, NO2, NO3 and pH to catch issues early'});
  recs.push({type:'Glass Wipe',name:'Glass and Algae Clean',freq:7,why:'Weekly wipe prevents algae from taking hold'});
  if(!salt) recs.push({type:'Gravel Vac',name:'Gravel Vacuum',freq:14,why:'Removes waste and detritus from substrate'});
  if(!salt&&pl_count>0) recs.push({type:'Pruning',name:'Plant Trim and Maintenance',freq:14,why:'Trim overgrowth and remove dead or yellowing leaves'});
  if(!salt){
    var co2_pres=(ud.equip||[]).filter(function(x){return x.tank_id===tid&&x.type==='CO2 System'&&x.config&&x.config.co2_type&&x.config.co2_type.indexOf('Pressurized')!==-1;});
    if(co2_pres.length) recs.push({type:'Other',name:'CO2 Bottle Level Check',freq:30,why:'Monthly check prevents unexpected CO2 loss mid-day'});
    var co2_inj=(ud.equip||[]).filter(function(x){return x.tank_id===tid&&x.type==='CO2 System'&&x.config&&x.config.co2_type&&x.config.co2_type.indexOf('Liquid')===-1;});
    if(co2_inj.length){
      recs.push({type:'Other',name:'Drop Checker Fluid Change',freq:14,why:'Reference solution loses accuracy after 1-2 weeks. Replace with fresh 4 dKH water and indicator drops.'});
      recs.push({type:'Other',name:'CO2 Diffuser Clean',freq:30,why:'Calcium deposits block the ceramic membrane and reduce bubble output. Soak in diluted white vinegar for 30 minutes.'});
    }
  }
  if(salt){
    recs.push({type:'Water Test',name:'Salinity Check',freq:3,why:'Evaporation raises salinity. Top off with RODI water only — never salt water.'});
    if(reef){
      recs.push({type:'Water Test',name:'Alkalinity (KH) Test',freq:3,why:'Corals consume alkalinity daily. Keep at 8-11 dKH for healthy coral growth.'});
      recs.push({type:'Water Test',name:'Calcium Test',freq:7,why:'Corals and coralline algae consume calcium. Keep at 380-450 ppm.'});
    }
    var has_skimmer_r=(ud.equip||[]).some(function(x){return x.tank_id===tid&&x.type==='Protein Skimmer';});
    if(has_skimmer_r) recs.push({type:'Equipment Service',name:'Protein Skimmer Cup Clean',freq:7,why:'Skimmate fills the collection cup weekly. Empty and rinse to maintain skimming efficiency.'});
  }
  return recs;
}
function get_disease_risks_s(tid, ud) {
  var tank_d=(ud.tanks||[]).find(function(t){return t.id===tid;});
  var salt=!!(tank_d&&tank_d.tank_type==='salt');
  var lr=last_r_s(tid,ud);
  var ammonia=lr?lr.ammonia:null, nitrite=lr?lr.nitrite:null, temp_f=lr?lr.temp_f:null;
  var risks=[];
  if((ammonia!==null&&parseFloat(ammonia)>0)||(nitrite!==null&&parseFloat(nitrite)>0)){
    risks.push({id:'fin_rot',reason:'Elevated ammonia/nitrite stresses fish — bacteria exploit weakened immunity'});
    risks.push({id:'columnaris',reason:'High ammonia/nitrite — columnaris thrives in stressed fish'});
    risks.push({id:'aeromonas',reason:'Poor water quality is the #1 trigger for bacterial ulcers'});
  }
  if(temp_f!==null&&parseFloat(temp_f)>82){
    var tc=Math.round((parseFloat(temp_f)-32)*5/9);
    risks.push({id:'columnaris',reason:'Temperature '+tc+'°C — columnaris is most aggressive above 28°C'});
    if(salt){
      risks.push({id:'marine_velvet',reason:'Warm water speeds up marine velvet (Amyloodinium) life cycle'});
    } else {
      risks.push({id:'velvet',reason:'Warm water speeds up velvet parasite life cycle'});
    }
  }
  var cutoff_ms=new Date().getTime()-14*86400000;
  var cutoff_str=new Date(cutoff_ms).toISOString().slice(0,10);
  var new_stock=(ud.stock||[]).filter(function(s){return s.tank_id===tid&&s.added_date&&s.added_date>=cutoff_str;});
  if(new_stock.length){
    if(salt){
      risks.push({id:'marine_ich',reason:'New fish added in the last 14 days — Cryptocaryon (marine ich) is the most common introduction'});
      risks.push({id:'marine_velvet',reason:'Marine velvet can be introduced via new fish; spreads extremely fast'});
      risks.push({id:'flukes',reason:'New fish may carry gill or skin flukes'});
      var has_clown=new_stock.some(function(s){return s.species_id&&(s.species_id.indexOf('clown')!==-1||s.species_id==='maroon_clownfish');});
      if(has_clown) risks.push({id:'brooklynella',reason:'New clownfish added — Brooklynella mainly affects clownfish'});
    } else {
      risks.push({id:'ich',reason:'New fish added in the last 14 days — ich is the most common introduction'});
      risks.push({id:'flukes',reason:'New fish may carry gill or skin flukes from the shop'});
      risks.push({id:'trichodina',reason:'Trichodina is very common in fish from Indian shops and farms'});
      risks.push({id:'velvet',reason:'Velvet can be introduced via new fish; spreads very fast'});
    }
  }
  var seen={},unique=[];
  risks.forEach(function(r){if(!seen[r.id]){seen[r.id]=true;unique.push(r);}});
  return unique;
}
function get_plant_risks_s(tid, ud) {
  var lr=last_r_s(tid,ud);
  var no3=lr?lr.nitrate:null, nh3=lr?lr.ammonia:null, gh=lr?lr.gh:null, tds=lr?lr.tds:null;
  var risks=[];
  if(no3!==null&&parseFloat(no3)<10) risks.push({id:'yellowing_leaves',reason:'Nitrate is '+no3+' ppm — below 10 ppm suggests nitrogen deficiency'});
  if(no3!==null&&parseFloat(no3)>20) risks.push({id:'algae_on_leaves',reason:'Nitrate is '+no3+' ppm — high nutrients feed algae on leaves'});
  if(gh!==null&&parseFloat(gh)<4) risks.push({id:'holes_in_leaves',reason:'GH is '+gh+' — below 4 indicates calcium/magnesium deficiency'});
  if(gh!==null&&parseFloat(gh)>20) risks.push({id:'brown_leaf_edges',reason:'GH is '+gh+' — very hard water can stress sensitive plants'});
  if(nh3!==null&&parseFloat(nh3)>0) risks.push({id:'root_rot',reason:'Ammonia is '+nh3+' ppm — elevated ammonia stresses plant roots'});
  if(tds!==null&&parseFloat(tds)>400) risks.push({id:'brown_leaf_edges',reason:'TDS is '+tds+' ppm — high mineral load can cause leaf edge burn'});
  var co2=get_co2_info_s(tid,ud);
  if(!co2) risks.push({id:'pale_new_growth',reason:'No CO2 equipment — plants in medium/high light need CO2 for strong growth'});
  var seen={},unique=[];
  risks.forEach(function(r){if(!seen[r.id]){seen[r.id]=true;unique.push(r);}});
  return unique;
}
function get_algae_risks_s(tid, ud) {
  var tank=(ud.tanks||[]).find(function(t){return t.id===tid;});
  var salt = !!(tank&&tank.tank_type==='salt');
  var light_h=get_light_hours_s(tid,ud), co2=get_co2_info_s(tid,ud);
  var lr=last_r_s(tid,ud);
  var nitrate=lr?lr.nitrate:null, ammonia=lr?lr.ammonia:null, nitrite=lr?lr.nitrite:null;
  var temp_f=lr?lr.temp_f:null, phosphate=lr?lr.phosphate:null, salinity=lr?lr.salinity:null;
  var has_plants=(ud.plants||[]).filter(function(p){return p.tank_id===tid;}).length>0;
  var filters=(ud.equip||[]).filter(function(x){return x.tank_id===tid&&x.type==='Filter'&&x.config&&x.config.flow_gph>0;});
  var total_gph=0; filters.forEach(function(f){total_gph+=(f.config.flow_gph||0);});
  var turnover=(tank&&tank.gallons&&total_gph)?total_gph/tank.gallons:null;
  var risks=[];
  var age_days=null;
  if(tank&&tank.setup_date) age_days=Math.floor((new Date().getTime()-new Date(tank.setup_date+'T00:00:00').getTime())/86400000);
  if(salt) {
    // Saltwater algae risks
    if(age_days!==null&&age_days<90) risks.push({id:'brown_diatom',reason:'New saltwater tank (age: '+age_days+' days) — diatom bloom is normal'});
    if((ammonia!==null&&ammonia>0)||(nitrite!==null&&nitrite>0)) risks.push({id:'brown_diatom',reason:'Ammonia/nitrite detected — tank still cycling'});
    if(turnover!==null&&turnover<20) risks.push({id:'reef_cyano',reason:'Low flow ('+Math.round(turnover)+'x turnover) — dead spots favour red slime'});
    if(nitrate!==null&&nitrate>10) risks.push({id:'reef_gha',reason:'Elevated nitrate ('+nitrate+' ppm) — promotes hair algae growth'});
    if(nitrate!==null&&nitrate>5) risks.push({id:'reef_cyano',reason:'High nutrients — nitrate '+nitrate+' ppm'});
    if(age_days!==null&&age_days<60&&(nitrate===null||nitrate<2)) risks.push({id:'dinoflagellates',reason:'New tank with ultra-low nutrients — prime conditions for dinos'});
    if(phosphate!==null&&phosphate>0.1) risks.push({id:'reef_gha',reason:'Elevated phosphate ('+phosphate+' ppm) favours algae growth'});
  } else {
    // Freshwater algae risks
    if(age_days!==null&&age_days<90) risks.push({id:'brown_diatom',reason:'Tank under 3 months old (age: '+age_days+' days)'});
    if((ammonia!==null&&ammonia>0)||(nitrite!==null&&nitrite>0)) risks.push({id:'brown_diatom',reason:'Ammonia/nitrite detected — tank may still be cycling'});
    if(light_h>=8&&!co2){risks.push({id:'hair_algae',reason:'High light ('+light_h+' h/day) without CO2'});risks.push({id:'green_spot',reason:'High light ('+light_h+' h/day) without CO2'});}
    if(phosphate!==null&&phosphate<0.2) risks.push({id:'green_spot',reason:'Very low phosphate ('+phosphate+' ppm) — main trigger for GSA'});
    if(light_h>0&&light_h<6) risks.push({id:'bba',reason:'Low light ('+light_h+' h/day) encourages BBA'});
    if(co2&&light_h>=8){risks.push({id:'bba',reason:'CO2 fluctuation risk with high-light setup'});risks.push({id:'staghorn',reason:'CO2 fluctuation risk with high-light setup'});}
    if(nitrate!==null&&nitrate>20){risks.push({id:'hair_algae',reason:'Elevated nitrate ('+nitrate+' ppm)'});risks.push({id:'cyanobacteria',reason:'High nutrients — nitrate '+nitrate+' ppm'});}
    if(temp_f!==null&&temp_f>82){var tc=Math.round((temp_f-32)*5/9);risks.push({id:'cyanobacteria',reason:'High temperature ('+tc+'°C) — cyanobacteria thrives in warm water'});}
    if(turnover!==null&&turnover<4) risks.push({id:'cyanobacteria',reason:'Low filter turnover ('+turnover.toFixed(1)+'x/hr) — poor flow favours cyanobacteria'});
    if(!has_plants) risks.push({id:'cyanobacteria',reason:'No plants to compete for nutrients'});
  }
  var seen={},unique=[];
  risks.forEach(function(r){if(!seen[r.id]){seen[r.id]=true;unique.push(r);}});
  return unique;
}
function get_food_recs_s(tid, ud) {
  var sk=(ud.stock||[]).filter(function(s){return s.tank_id===tid&&!s.preview;});
  if(!sk.length) return null;
  var needs={};
  function need(fid,nm){if(!needs[fid])needs[fid]=[];if(needs[fid].indexOf(nm)===-1)needs[fid].push(nm);}
  sk.forEach(function(s){
    var sp=get_sp_s(ud)[s.species_id]; if(!sp) return;
    var nm=sp.name, type=sp.type, diet=DIET_MAP[s.species_id];
    if(type==='Shrimp'){need('shrimp_food',nm);need('blanched_veg',nm);if(s.species_id==='bamboo_shrimp')need('powder_food',nm);else need('brine_shrimp',nm);}
    else if(type==='Snail'){need('algae_wafer',nm);need('calcium',nm);need('blanched_veg',nm);}
    else if(type==='Crayfish'){need('sinking',nm);need('blanched_veg',nm);need('bloodworm',nm);need('calcium',nm);}
    else if(type==='Amphibian'){need('frog_pellet',nm);need('bloodworm',nm);}
    else if(type==='Turtle'){need('carnivore_p',nm);need('bloodworm',nm);}
    else{
      if(diet==='bottom'){need('sinking',nm);need('bloodworm',nm);}
      else if(diet==='nano_bottom'){need('nano_pellet',nm);need('sinking',nm);}
      else if(diet==='algae'){need('algae_wafer',nm);need('spirulina',nm);}
      else if(diet==='carnivore'){need('carnivore_p',nm);need('bloodworm',nm);need('brine_shrimp',nm);}
      else if(diet==='livebearer'){need('flake',nm);need('spirulina',nm);need('bloodworm',nm);}
      else if(diet==='nano'){need('nano_pellet',nm);need('brine_shrimp',nm);need('bloodworm',nm);}
      else if(diet==='goldfish'){need('goldfish_f',nm);need('bloodworm',nm);}
      else if(diet==='coldwater'){need('flake',nm);need('bloodworm',nm);}
      else if(diet==='filter_feed'){need('powder_food',nm);}
      else if(diet==='frog'){need('frog_pellet',nm);need('bloodworm',nm);}
      else{need('flake',nm);need('bloodworm',nm);need('brine_shrimp',nm);}
    }
  });
  if(needs.bloodworm&&needs.brine_shrimp) delete needs.brine_shrimp;
  return needs;
}

// ===== CALC API HANDLERS =====
async function handle_calc_dash(request, env) {
  var auth = await auth_check(request, env);
  if (!auth) return new Response('Unauthorized', {status:401});
  var row = await env.DB.prepare('SELECT data FROM user_data WHERE user_id=?').bind(auth.sub).first();
  if (!row) return json_r({alerts:[], water_recs:[]});
  var ud = JSON.parse(row.data);
  var url = new URL(request.url);
  var tid = url.searchParams.get('tid');
  if (!tid) return json_r({error:'missing tid'}, 400);
  var lr = last_r_s(tid, ud);
  return json_r({alerts: get_param_alerts_s(tid, ud), water_recs: get_water_recs_s(lr, tid, ud)});
}
async function handle_calc_maint(request, env) {
  var auth = await auth_check(request, env);
  if (!auth) return new Response('Unauthorized', {status:401});
  var row = await env.DB.prepare('SELECT data FROM user_data WHERE user_id=?').bind(auth.sub).first();
  if (!row) return json_r({rec_tasks:[]});
  var ud = JSON.parse(row.data);
  var url = new URL(request.url);
  var tid = url.searchParams.get('tid');
  if (!tid) return json_r({error:'missing tid'}, 400);
  return json_r({rec_tasks: get_rec_tasks_s(tid, ud)});
}
async function handle_calc_recs(request, env) {
  var auth = await auth_check(request, env);
  if (!auth) return new Response('Unauthorized', {status:401});
  var row = await env.DB.prepare('SELECT data FROM user_data WHERE user_id=?').bind(auth.sub).first();
  if (!row) return json_r({food_recs:null});
  var ud = JSON.parse(row.data);
  var url = new URL(request.url);
  var tid = url.searchParams.get('tid');
  if (!tid) return json_r({error:'missing tid'}, 400);
  return json_r({food_recs: get_food_recs_s(tid, ud)});
}
async function handle_calc_risks(request, env) {
  var auth = await auth_check(request, env);
  if (!auth) return new Response('Unauthorized', {status:401});
  var row = await env.DB.prepare('SELECT data FROM user_data WHERE user_id=?').bind(auth.sub).first();
  if (!row) return json_r({disease_risks:[], algae_risks:[], plant_risks:[]});
  var ud = JSON.parse(row.data);
  var url = new URL(request.url);
  var tid = url.searchParams.get('tid');
  if (!tid) return json_r({error:'missing tid'}, 400);
  return json_r({
    disease_risks: get_disease_risks_s(tid, ud),
    algae_risks:   get_algae_risks_s(tid, ud),
    plant_risks:   get_plant_risks_s(tid, ud)
  });
}


// ===== WEB PUSH =====
function b64u_enc(buf) {
  return btoa(String.fromCharCode.apply(null, new Uint8Array(buf)))
    .replace(/\+/g,'-').replace(/\//g,'_').replace(/=/g,'');
}
function b64u_dec(str) {
  var s = str.replace(/-/g,'+').replace(/_/g,'/');
  while (s.length % 4) s += '=';
  return Uint8Array.from(atob(s), function(c){ return c.charCodeAt(0); }).buffer;
}
function concat_buf() {
  var parts = Array.prototype.slice.call(arguments);
  var total = parts.reduce(function(s,p){ return s+(p.byteLength||p.length); }, 0);
  var out = new Uint8Array(total), off = 0;
  parts.forEach(function(p){ out.set(new Uint8Array(p.buffer||p), off); off+=(p.byteLength||p.length); });
  return out;
}
async function encrypt_push_payload(text, p256dh_b64u, auth_b64u) {
  var enc = new TextEncoder();
  var ua_pub  = new Uint8Array(b64u_dec(p256dh_b64u));
  var auth_s  = new Uint8Array(b64u_dec(auth_b64u));
  var as_pair = await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'}, true, ['deriveBits']);
  var as_pub  = new Uint8Array(await crypto.subtle.exportKey('raw', as_pair.publicKey));
  var ua_key  = await crypto.subtle.importKey('raw', ua_pub, {name:'ECDH',namedCurve:'P-256'}, false, []);
  var ecdh    = new Uint8Array(await crypto.subtle.deriveBits({name:'ECDH',public:ua_key}, as_pair.privateKey, 256));
  var key_info= concat_buf(enc.encode('WebPush: info\0'), ua_pub, as_pub);
  var ecdh_k  = await crypto.subtle.importKey('raw', ecdh, {name:'HKDF'}, false, ['deriveBits']);
  var ikm     = new Uint8Array(await crypto.subtle.deriveBits({name:'HKDF',hash:'SHA-256',salt:auth_s,info:key_info}, ecdh_k, 256));
  var salt    = crypto.getRandomValues(new Uint8Array(16));
  var ik1     = await crypto.subtle.importKey('raw', ikm, {name:'HKDF'}, false, ['deriveBits']);
  var cek_b   = new Uint8Array(await crypto.subtle.deriveBits({name:'HKDF',hash:'SHA-256',salt:salt,info:enc.encode('Content-Encoding: aes128gcm\0')}, ik1, 128));
  var ik2     = await crypto.subtle.importKey('raw', ikm, {name:'HKDF'}, false, ['deriveBits']);
  var nonce_b = new Uint8Array(await crypto.subtle.deriveBits({name:'HKDF',hash:'SHA-256',salt:salt,info:enc.encode('Content-Encoding: nonce\0')}, ik2, 96));
  var pt      = enc.encode(text);
  var padded  = new Uint8Array(pt.length + 1); padded.set(pt); padded[pt.length] = 2;
  var cek     = await crypto.subtle.importKey('raw', cek_b, {name:'AES-GCM'}, false, ['encrypt']);
  var cipher  = new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv:nonce_b}, cek, padded));
  var rs = 4096;
  var hdr = new Uint8Array(16+4+1+as_pub.length);
  hdr.set(salt,0); hdr[16]=(rs>>>24)&0xff; hdr[17]=(rs>>>16)&0xff; hdr[18]=(rs>>>8)&0xff; hdr[19]=rs&0xff;
  hdr[20]=as_pub.length; hdr.set(as_pub,21);
  return concat_buf(hdr, cipher);
}
async function vapid_jwt(origin, env) {
  var now = Math.floor(Date.now() / 1000);
  var hdr = b64u_enc(new TextEncoder().encode(JSON.stringify({typ:'JWT',alg:'ES256'})));
  var pld = b64u_enc(new TextEncoder().encode(JSON.stringify({aud:origin, exp:now+43200, sub:'mailto:admin@aquatracker.app'})));
  var msg = hdr + '.' + pld;
  var key = await crypto.subtle.importKey('pkcs8', b64u_dec(env.VAPID_PRIVATE_KEY), {name:'ECDSA',namedCurve:'P-256'}, false, ['sign']);
  var sig = await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'}, key, new TextEncoder().encode(msg));
  return msg + '.' + b64u_enc(sig);
}
async function send_push(sub, env, msg) {
  try {
    var origin = new URL(sub.endpoint).origin;
    var jwt = await vapid_jwt(origin, env);
    var headers = {'Authorization':'vapid t='+jwt+',k='+env.VAPID_PUBLIC_KEY, 'TTL':'86400'};
    var body = null;
    if (msg && sub.p256dh && sub.auth) {
      try {
        var enc_body = await encrypt_push_payload(msg, sub.p256dh, sub.auth);
        headers['Content-Type'] = 'application/octet-stream';
        headers['Content-Encoding'] = 'aes128gcm';
        headers['Content-Length'] = String(enc_body.byteLength);
        body = enc_body;
      } catch(e) { headers['Content-Length'] = '0'; }
    } else {
      headers['Content-Length'] = '0';
    }
    var res = await fetch(sub.endpoint, {method:'POST', headers:headers, body:body});
    return res.status;
  } catch(e) { return 0; }
}
function date_add(date_str, days) {
  var d = new Date(date_str + 'T00:00:00Z');
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}
function get_due_tasks_s(now_utc, ud) {
  var tz_offset = (ud.pref && ud.pref.tz_offset != null) ? ud.pref.tz_offset : 0;
  var raw_local_min = now_utc.utc_hour * 60 + now_utc.utc_minute - tz_offset;
  var local_total_min = ((raw_local_min % 1440) + 1440) % 1440;
  var local_window = Math.floor(local_total_min / 30); // which 30-min slot we're in
  var now_hour_str = now_utc.utc_date + 'T' + (now_utc.utc_hour < 10 ? '0' : '') + now_utc.utc_hour;
  var result = [];
  // Snooze: fire once at the :00 cron tick of the chosen UTC hour
  if (now_utc.utc_minute < 30) {
    (ud.tasks || []).forEach(function(t) {
      if (t.snooze_fire_at === now_hour_str) result.push(t);
    });
  }
  // Regular notifications: fire in the matching 30-min local window
  var local_date = date_add(now_utc.utc_date, Math.floor(raw_local_min / 1440));
  var tomorrow = date_add(local_date, 1);
  var day_after = date_add(local_date, 2);
  (ud.tasks || []).forEach(function(t) {
    if (t.snooze_fire_at === now_hour_str) return;
    if (!t.next_due) return;
    var n = t.notify || 'on_day';
    if (n === 'none') return;
    var nm = t.notify_min != null ? t.notify_min : ((t.notify_hour != null ? t.notify_hour : 8) * 60);
    if (Math.floor(nm / 30) !== local_window) return;
    if (t.next_due < local_date)               { result.push(t); return; }
    if (n === 'on_day'        && t.next_due === local_date) { result.push(t); return; }
    if (n === '1_day_before'  && t.next_due === tomorrow)   { result.push(t); return; }
    if (n === '2_days_before' && t.next_due === day_after)  { result.push(t); return; }
  });
  return result;
}
// Server-side reservoir remaining calculation (mirrors client-side reservoir_remaining)
function res_count_dose_days_s(from_str, to_str, dow) {
  if (!dow || !dow.length) return Math.round((new Date(to_str+'T00:00:00') - new Date(from_str+'T00:00:00')) / 86400000);
  var count = 0;
  var cur = new Date(from_str + 'T00:00:00');
  var end = new Date(to_str + 'T00:00:00');
  cur.setDate(cur.getDate() + 1);
  while (cur <= end) { if (dow.indexOf(cur.getDay()) !== -1) count++; cur.setDate(cur.getDate() + 1); }
  return count;
}
function res_doses_to_cal_days_s(doses, dow, today_str) {
  if (!doses || doses <= 0) return 0;
  if (!dow || !dow.length) return doses;
  var count = 0, cal = 0;
  var d = new Date(today_str + 'T00:00:00');
  d.setDate(d.getDate() + 1);
  while (count < doses && cal < 730) { if (dow.indexOf(d.getDay()) !== -1) count++; cal++; d.setDate(d.getDate() + 1); }
  return cal;
}
function res_remaining_s(r, today_str) {
  var total = (r.ingredients||[]).reduce(function(s,x){return s+(x.concentrate_ml||0);},0) + (r.water_ml||0) || r.total_ml || 0;
  if (!total || !r.daily_dose_ml || !r.snapshot_date) return null;
  var doses_used = res_count_dose_days_s(r.snapshot_date, today_str, r.dose_dow);
  var ml = Math.max(0, (r.snapshot_ml || 0) - doses_used * r.daily_dose_ml);
  var doses_left = r.daily_dose_ml > 0 ? Math.floor(ml / r.daily_dose_ml) : null;
  var days_left = doses_left !== null ? res_doses_to_cal_days_s(doses_left, r.dose_dow, today_str) : null;
  return {ml: ml, pct: Math.round(ml / total * 100), doses_left: doses_left, days_left: days_left};
}
function get_low_res_s(ud, today_str) {
  var tank_map = {};
  (ud.tanks || []).forEach(function(t){ tank_map[t.id] = t.name; });
  var alerts = [];
  (ud.reservoirs || []).forEach(function(r) {
    if (!tank_map[r.tank_id]) return;
    var rem = res_remaining_s(r, today_str);
    if (!rem) return;
    var is_low = (rem.days_left != null && rem.days_left <= 5) || rem.pct <= 10;
    if (!is_low) return;
    var days_msg = rem.doses_left != null
      ? rem.doses_left + ' doses left' + (rem.days_left !== rem.doses_left ? ' (~' + rem.days_left + ' days)' : '')
      : rem.pct + '% remaining';
    alerts.push({name: r.name, tank: tank_map[r.tank_id] || 'your tank', days_msg: days_msg});
  });
  return alerts;
}
function get_qt_complete_s(ud, local_date) {
  var tank_map = {};
  (ud.tanks || []).forEach(function(t){ tank_map[t.id] = t; });
  var alerts = [];
  (ud.stock || []).forEach(function(s) {
    if (!s.qt_start) return;
    var qt_days = s.qt_days || 28;
    var da = new Date(s.qt_start + 'T00:00:00Z');
    var db = new Date(local_date + 'T00:00:00Z');
    var elapsed = Math.round((db - da) / 86400000);
    if (elapsed < qt_days) return;
    var tank = tank_map[s.tank_id];
    if (tank && tank.is_qt) {
      alerts.push({name: s.display_name || s.species_id, tank: tank.name});
    }
  });
  return alerts;
}
async function handle_scheduled(env) {
  var now = new Date();
  var now_utc = {
    utc_date:   now.toISOString().slice(0,10),
    utc_hour:   now.getUTCHours(),
    utc_minute: now.getUTCMinutes()
  };
  var rows = await env.DB.prepare(
    'SELECT ps.id, ps.endpoint, ps.p256dh, ps.auth, ud.data, ud.pref FROM push_subscriptions ps JOIN user_data ud ON ps.user_id = ud.user_id'
  ).all();
  var dead = [];
  for (var row of (rows.results || [])) {
    try {
      var ud = JSON.parse(row.data);
      ud.pref = row.pref ? JSON.parse(row.pref) : {};
      var tz_offset = (ud.pref && ud.pref.tz_offset != null) ? ud.pref.tz_offset : 0;
      var raw_local_min = now_utc.utc_hour * 60 + now_utc.utc_minute - tz_offset;
      var local_total_min = ((raw_local_min % 1440) + 1440) % 1440;
      var local_window = Math.floor(local_total_min / 30);
      var local_date = date_add(now_utc.utc_date, Math.floor(raw_local_min / 1440));
      var tank_map = {};
      (ud.tanks || []).forEach(function(t){ tank_map[t.id] = t.name; });
      var due = get_due_tasks_s(now_utc, ud);
      // fire low-reservoir and QT-complete alerts once per day at the 8am local slot (window 16 = 8:00–8:29am)
      var low_res = local_window === 16 ? get_low_res_s(ud, local_date) : [];
      var qt_done = local_window === 16 ? get_qt_complete_s(ud, local_date) : [];
      var msgs = [];
      if (due.length === 1) {
        msgs.push(due[0].name + ' — ' + (tank_map[due[0].tank_id] || 'your tank'));
      } else if (due.length > 1) {
        var tnames = due.map(function(t){ return tank_map[t.tank_id]; })
          .filter(function(v,i,a){ return a.indexOf(v) === i; }).join(', ');
        msgs.push(due.length + ' tasks due — ' + tnames);
      }
      low_res.forEach(function(a) {
        msgs.push(a.name + ' running low (' + a.days_msg + ') — ' + a.tank);
      });
      qt_done.forEach(function(a) {
        msgs.push(a.name + ' has completed quarantine in ' + a.tank + ' — ready to move!');
      });
      if (msgs.length === 0) continue;
      var status = await send_push(row, env, msgs.join('\n'));
      if (status === 410 || status === 404) dead.push(row.id);
    } catch(e) {}
  }
  for (var did of dead) {
    await env.DB.prepare('DELETE FROM push_subscriptions WHERE id=?').bind(did).run();
  }
}
async function handle_push_pubkey(request, env) {
  return json_r({key: env.VAPID_PUBLIC_KEY || ''});
}
async function handle_push_subscribe(request, env) {
  var p = await auth_check(request, env);
  if (!p) return json_r({error:'Unauthorized'}, 401);
  try {
    var body = await request.json();
    if (!body.endpoint || !body.p256dh || !body.auth) return json_r({error:'Invalid subscription'}, 400);
    var id = p.sub + '_' + body.endpoint.slice(-20);
    await env.DB.prepare('INSERT OR REPLACE INTO push_subscriptions (id,user_id,endpoint,p256dh,auth,created_at) VALUES (?,?,?,?,?,?)')
      .bind(id, p.sub, body.endpoint, body.p256dh, body.auth, new Date().toISOString()).run();
    return json_r({ok:true});
  } catch(e) { return json_r({error:e.message}, 500); }
}
async function handle_push_unsubscribe(request, env) {
  var p = await auth_check(request, env);
  if (!p) return json_r({error:'Unauthorized'}, 401);
  try {
    var body = await request.json();
    await env.DB.prepare('DELETE FROM push_subscriptions WHERE user_id=? AND endpoint=?').bind(p.sub, body.endpoint).run();
    return json_r({ok:true});
  } catch(e) { return json_r({error:e.message}, 500); }
}

function esc_s(s) {
  return String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}
async function handle_snapshot_create(request, env) {
  var p = await auth_check(request, env);
  if (!p) return json_r({error:'Unauthorized'}, 401);
  try {
    await env.DB.exec('CREATE TABLE IF NOT EXISTS tank_snapshots (code TEXT PRIMARY KEY, user_id TEXT, data TEXT, expires_at TEXT)');
    var body = await request.json();
    var code = '';
    var chars = 'abcdefghjkmnpqrstuvwxyz23456789';
    for (var i = 0; i < 8; i++) code += chars[Math.floor(Math.random() * chars.length)];
    var expires_at = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();
    await env.DB.prepare('INSERT OR REPLACE INTO tank_snapshots (code,user_id,data,expires_at) VALUES (?,?,?,?)')
      .bind(code, p.sub, JSON.stringify(body), expires_at).run();
    return json_r({code:code, url:'/s/'+code});
  } catch(e) { return json_r({error:'Server error: '+e.message}, 500); }
}
async function handle_snapshot_view(request, env) {
  const url = new URL(request.url);
  var code = url.pathname.slice(3);
  if (!code) return new Response('Not found', {status:404});
  try {
    await env.DB.exec('CREATE TABLE IF NOT EXISTS tank_snapshots (code TEXT PRIMARY KEY, user_id TEXT, data TEXT, expires_at TEXT)');
    var row = await env.DB.prepare('SELECT data,expires_at FROM tank_snapshots WHERE code=?').bind(code).first();
    if (!row) return new Response('<!DOCTYPE html><html><body>Snapshot not found or has expired.</body></html>', {status:404,headers:{'Content-Type':'text/html'}});
    if (row.expires_at && new Date(row.expires_at) < new Date()) {
      await env.DB.prepare('DELETE FROM tank_snapshots WHERE code=?').bind(code).run();
      return new Response('<!DOCTYPE html><html><body>This snapshot has expired.</body></html>', {status:410,headers:{'Content-Type':'text/html'}});
    }
    var d = JSON.parse(row.data);
    var tank = d.tank || {};
    var stock_rows = (d.stock||[]).map(function(s){ return '<tr><td>'+esc_s(s.name)+'</td><td>'+s.qty+'</td><td>'+esc_s(s.notes||'')+'</td></tr>'; }).join('');
    var plant_rows = (d.plants||[]).map(function(pl){ return '<tr><td>'+esc_s(pl.name)+'</td><td>'+pl.qty+'</td></tr>'; }).join('');
    var param_rows = d.water_last ? Object.keys(d.water_last).filter(function(k){ return d.water_last[k]!==null&&d.water_last[k]!==undefined; }).map(function(k){ return '<tr><td>'+esc_s(k)+'</td><td>'+esc_s(String(d.water_last[k]))+'</td></tr>'; }).join('') : '';
    var html = '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+esc_s(tank.name||'Tank Snapshot')+'</title>' +
      '<style>body{font-family:system-ui,sans-serif;max-width:600px;margin:0 auto;padding:16px;color:#1a2535}h1{font-size:20px;color:#0a2342}table{width:100%;border-collapse:collapse;margin:12px 0}th,td{text-align:left;padding:7px 10px;border-bottom:1px solid #eee}th{background:#f5f8fb;font-weight:600;font-size:12px;color:#666;text-transform:uppercase}h2{font-size:15px;margin:20px 0 6px;color:#0a2342}.sub{font-size:12px;color:#888;margin-bottom:4px}</style>' +
      '</head><body><h1>&#x1F420; '+esc_s(tank.name||'Tank Snapshot')+'</h1>' +
      '<div class="sub">'+esc_s((tank.type||'')+(tank.gallons?' · '+tank.gallons+' gal':''))+'</div>' +
      '<div class="sub">AquaTracker shared snapshot</div>' +
      (stock_rows ? '<h2>Livestock</h2><table><tr><th>Species</th><th>Qty</th><th>Notes</th></tr>'+stock_rows+'</table>' : '') +
      (plant_rows ? '<h2>Plants</h2><table><tr><th>Species</th><th>Qty</th></tr>'+plant_rows+'</table>' : '') +
      (param_rows ? '<h2>Last Water Reading</h2><table><tr><th>Parameter</th><th>Value</th></tr>'+param_rows+'</table>' : '') +
      '<p style="font-size:12px;color:#aaa;margin-top:32px">Shared via <a href="/">AquaTracker</a></p></body></html>';
    return new Response(html, {headers:{'Content-Type':'text/html;charset=utf-8','Cache-Control':'public,max-age=3600'}});
  } catch(e) { return new Response('Error: '+e.message, {status:500}); }
}

const APP_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
<meta name="theme-color" content="#0a2342">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="AquaTracker">
<link rel="manifest" href="/manifest.json">
<link rel="apple-touch-icon" href="/icon.svg">
<title>AquaTracker</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"><\/script>
<style>
:root {
  --deep:#0a2342; --mid:#1a6b8a; --surf:#4db8d4; --accent:#7fffd4;
  --bg:#f0f8ff; --bg2:#f4f6fa; --card:#fff; --text:#1a2333; --muted:#6b7a8d;
  --ok:#3ab87a; --warn:#e8a838; --danger:#e05252; --red:#e05252;
  --border:#e0e6ee;
  --r:8px; --sh:0 2px 8px rgba(0,0,0,.10);
}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:system-ui,sans-serif;background:var(--bg);color:var(--text);min-height:100vh}
.nav{background:var(--deep);color:#fff;display:flex;align-items:center;gap:12px;padding:0 16px;padding-top:env(safe-area-inset-top);height:calc(54px + env(safe-area-inset-top));position:sticky;top:0;z-index:100}
.logo{font-size:17px;font-weight:700;white-space:nowrap}
.nav-r{display:flex;align-items:center;gap:6px;margin-left:auto;flex-wrap:wrap;padding:4px 0}
.nav select{background:rgba(255,255,255,.15);color:#fff;border:1px solid rgba(255,255,255,.3);border-radius:6px;padding:5px 8px;font-size:13px;max-width:200px}
.nav select option{background:var(--deep)}
.prof-wrap{position:relative}
.prof-btn{background:rgba(255,255,255,.15);border:1px solid rgba(255,255,255,.3);border-radius:6px;color:#fff;padding:5px 10px;font-size:13px;cursor:pointer;display:flex;align-items:center;gap:6px}
.prof-btn:hover{background:rgba(255,255,255,.25)}
.prof-menu{display:none;position:absolute;right:0;top:calc(100% + 6px);background:#fff;border-radius:8px;box-shadow:0 4px 16px rgba(0,0,0,.18);min-width:170px;z-index:200;overflow:hidden}
.prof-menu.open{display:block}
.prof-menu button{display:block;width:100%;text-align:left;padding:10px 14px;border:none;background:none;cursor:pointer;font-size:13px;color:#1a2a3a}
.prof-menu button:hover{background:#f0f4f8}
.prof-menu hr{margin:2px 0;border:none;border-top:1px solid #e8edf2}
.db-status{display:inline-flex;align-items:center;gap:5px;font-size:12px;color:rgba(255,255,255,.8);white-space:nowrap}
.db-dot{width:8px;height:8px;border-radius:50%;flex-shrink:0}
.db-dot.live{background:#4caf50;box-shadow:0 0 6px #4caf50}
.db-dot.offline{background:#f44336}
.db-dot.connecting{background:#ff9800;animation:db-blink 1s infinite}
@keyframes db-blink{0%,100%{opacity:1}50%{opacity:.3}}
.tabs{display:flex;background:var(--mid);overflow-x:auto;padding:0 8px}
.prev-bar{background:#fef3d5;border-bottom:2px solid #e8a838;padding:8px 16px;font-size:13px;color:#7a4f00;display:flex;align-items:center;gap:10px;position:fixed;top:calc(54px + env(safe-area-inset-top));left:0;right:0;z-index:50}
.prev-bar strong{font-weight:700}
.prev-bar .btn-del-prev{background:none;border:1px solid #c8870a;color:#7a4f00;border-radius:4px;padding:3px 10px;font-size:12px;cursor:pointer}
.tab{background:none;border:none;color:rgba(255,255,255,.7);padding:13px 16px;font-size:14px;cursor:pointer;white-space:nowrap;border-bottom:3px solid transparent;transition:.15s;font-family:inherit}
.tab:hover{color:#fff}
.tab.on{color:#fff;border-bottom-color:var(--accent)}
.panel{display:none;padding:18px;max-width:980px;margin:0 auto}
.panel.on{display:block}
.card{background:var(--card);border-radius:var(--r);box-shadow:var(--sh);padding:18px;margin-bottom:14px}
.ctitle{font-size:15px;font-weight:700;color:var(--deep);margin-bottom:12px;display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}
.frow{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin-bottom:10px}
.fg{display:flex;flex-direction:column;gap:3px}
label{font-size:12px;color:var(--muted);font-weight:600}
input,select,textarea{border:1px solid #d0dae4;border-radius:6px;padding:7px 9px;font-size:13px;font-family:inherit;background:#fff;transition:border-color .15s;width:100%}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--surf)}
textarea{resize:vertical;min-height:60px}
.btn{border:none;border-radius:6px;padding:7px 14px;font-size:13px;font-weight:600;cursor:pointer;transition:opacity .15s;display:inline-flex;align-items:center;gap:5px;font-family:inherit}
.btn:hover{opacity:.85}
.bp{background:var(--surf);color:#fff}
.bd{background:var(--danger);color:#fff}
.bg{background:#eef2f6;color:var(--text)}
.bs{padding:4px 10px;font-size:12px}
.tw{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px}
th{background:#f5f8fb;color:var(--muted);font-weight:600;text-align:left;padding:7px 9px;white-space:nowrap}
td{padding:7px 9px;border-top:1px solid #eef0f3;vertical-align:middle}
tr:hover td{background:#f9fbfc}
.pill{display:inline-block;border-radius:20px;padding:2px 9px;font-size:11px;font-weight:700}
.pok{background:#d4f5e5;color:#1a7a4a}
.pwarn{background:#fef3d5;color:#8a5a00}
.pdanger{background:#fde0e0;color:#a01818}
.pmuted{background:#eef0f3;color:var(--muted)}
.trow{border-left:4px solid transparent}
.tover{border-left-color:var(--danger)}
.tsoon{border-left-color:var(--warn)}
.tok{border-left-color:var(--ok)}
.chart-wrap{position:relative;height:260px;margin-top:12px}
.overlay{display:none;position:fixed;inset:0;background:rgba(0,0,0,.45);z-index:200;align-items:center;justify-content:center;padding:14px}
.overlay.on{display:flex}
.mbox{background:#fff;border-radius:var(--r);padding:22px;width:100%;max-width:520px;max-height:92vh;overflow-y:auto}
.mtitle{font-size:16px;font-weight:700;color:var(--deep);margin-bottom:14px}
.mact{display:flex;gap:8px;justify-content:flex-end;margin-top:14px}
.empty-s{text-align:center;padding:40px 16px;color:var(--muted)}
.empty-s h2{color:var(--deep);margin-bottom:8px;font-size:20px}
.empty-s p{margin-bottom:18px;font-size:14px}
.dgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:14px}
.scard{background:var(--card);border-radius:var(--r);box-shadow:var(--sh);padding:14px 18px}
.slbl{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.5px;font-weight:600}
.sval{font-size:24px;font-weight:700;color:var(--deep);margin-top:2px}
.ssub{font-size:11px;color:var(--muted);margin-top:1px}
.cok{background:#d4f5e5;border-radius:var(--r);padding:10px 14px;color:#1a7a4a;font-weight:600;margin-bottom:12px;font-size:14px}
.cwarn{background:#fde0e0;border-radius:var(--r);padding:10px 14px;color:#a01818;font-weight:600;margin-bottom:12px;font-size:14px}
.cinfo{background:#e8f4fb;border-radius:var(--r);padding:10px 14px;color:#1a5a7a;font-weight:600;margin-bottom:12px;font-size:14px}
.emsg{color:var(--muted);font-size:13px;padding:4px 0}
.bl-bar{background:#eef0f3;border-radius:20px;height:10px;overflow:hidden;margin:6px 0 4px}
.bl-fill{height:100%;border-radius:20px;transition:width .3s}
.cfg-box{background:#f5f8fb;border-radius:6px;padding:8px 12px;font-size:12px;color:var(--muted);margin-top:6px}
.cfg-sep{height:1px;background:#eef0f3;margin:8px 0}
@media(max-width:600px){
  .logo{font-size:14px}
  .panel{padding:10px}
  .tab{padding:20px 14px;font-size:14px}
  .frow{grid-template-columns:1fr}
}
</style>
</head>
<body>

<nav class="nav">
  <span class="logo">&#x1F420; AquaTracker</span>
  <div class="nav-r">
    <select id="t_sel" title="Switch active tank"></select>
    <span id="tank_type_badge" style="font-size:11px;white-space:nowrap"></span>
    <button class="btn bg bs" onclick="do_add_tank()">+ Tank</button>
    <button class="btn bg bs" onclick="do_add_preview()">&#x1F9EA; Preview</button>
    <span id="sync_ind" style="font-size:11px;color:rgba(255,255,255,.6);white-space:nowrap"></span>
    <span class="db-status" id="db_status"><span class="db-dot connecting" id="db_dot"></span><span id="db_lbl">Connecting</span></span>
    <div class="prof-wrap" id="prof_wrap">
      <button class="prof-btn" onclick="toggle_prof_menu()">
        <span>&#x1F464;</span><span id="nav_uname">Account</span><span>&#x25BE;</span>
      </button>
      <div class="prof-menu" id="prof_menu">
        <button onclick="do_settings();toggle_prof_menu()">&#x2699;&#xFE0F; Settings</button>
        <hr>
        <button onclick="do_logout()">&#x1F510; Log out</button>
      </div>
    </div>
  </div>
</nav>

<div class="tabs">
  <button class="tab on" data-t="dash">Dashboard</button>
  <button class="tab" data-t="life">My Tank</button>
  <button class="tab" data-t="wlog">Logs</button>
  <button class="tab" data-t="maint">Maintenance</button>
  <button class="tab" data-t="recs">Recommendations</button>
  <button class="tab" data-t="tools">Toolkit</button>
  <button class="tab" data-t="howto">How To</button>
</div>

<div id="prev_bar" class="prev-bar" style="display:none">
  &#x1F9EA; <strong>Preview Tank</strong> &mdash; This tank is for testing only and is excluded from exports.
  <button class="btn-del-prev" onclick="do_del_preview()">Delete Preview</button>
</div>
<div id="prev_bar_spacer" style="display:none;height:38px"></div>

<div id="p-dash"  class="panel on"></div>
<div id="p-life"  class="panel"></div>
<div id="p-wlog"  class="panel"></div>
<div id="p-maint" class="panel"></div>
<div id="p-recs"  class="panel"></div>
<div id="p-tools" class="panel"></div>
<div id="p-howto" class="panel"></div>

<div id="ov" class="overlay" onclick="if(event.target===this)cm()">
  <div class="mbox" id="mb"></div>
</div>

<script>
var _sp = {}, _sp_salt = {}, _pl = {}, _group_pos = {}, _fert = {}, _algae = {}, _dis = {}, _pldis = {}, _diet = {}, _food = {};
async function load_ref_data() {
  var r = await fetch('/api/ref/all');
  var d = await r.json();
  _sp = d.sp; _sp_salt = d.sp_salt || {}; _pl = d.pl; _group_pos = d.group_pos;
  _fert = d.fert; _algae = d.algae; _dis = d.dis;
  _pldis = d.pldis; _diet = d.diet; _food = d.food;
}
async function api_get(path) {
  var tok = localStorage.getItem('aq_token');
  var r = await fetch(path, {headers:{'Authorization':'Bearer '+tok}, cache:'no-store'});
  if (r.status === 401) { do_logout(); return null; }
  return r.json();
}

function get_plant_pos(pid) { var p = _pl[pid]; return p ? (_group_pos[p.group] || 'Midground') : ''; }

// ===== STORAGE =====
// In-memory data cache — populated on login, stays for the session
var _aq = null;
var _sync_timer = null;
var _last_load = 0; // timestamp of last successful D1 load

function ld() {
  var d = _aq || mt();
  if (!Array.isArray(d.feeding))        d.feeding       = [];
  if (!Array.isArray(d.ferts))          d.ferts         = [];
  if (!Array.isArray(d.reservoirs))     d.reservoirs    = [];
  if (!Array.isArray(d.maint_log))      d.maint_log     = [];
  if (!Array.isArray(d.treatment_log))  d.treatment_log = [];
  if (!d.custom_sp)                     d.custom_sp     = {};
  return d;
}

function sv(d) {
  _aq = d;
  if (_sync_timer) clearTimeout(_sync_timer);
  set_sync_ind('saving');
  // Debounce: wait 1.5 s after the last change before sending to server
  _sync_timer = setTimeout(do_sync, 1500);
}
function mt() { return {tanks:[], equip:[], plants:[], stock:[], tasks:[], water:[], feeding:[], ferts:[], custom_sp:{}, maint_log:[], treatment_log:[]}; }
// Merged species lookup: built-in SP + user custom_sp
function get_sp(d, tid) {
  if (tid && is_salt(tid)) return Object.assign({}, _sp_salt, d ? d.custom_sp : {});
  return Object.assign({}, _sp, d ? d.custom_sp : {});
}
function add_custom_sp(sp_id, name, type, tmin, tmax, pmin, pmax, gmin, gmax, size_in, min_gal, bioload, level, note, zone, activity) {
  var d = ld();
  d.custom_sp[sp_id] = {name:name, type:type||'Fish', tmin:parseFloat(tmin)||72, tmax:parseFloat(tmax)||82,
    pmin:parseFloat(pmin)||6.5, pmax:parseFloat(pmax)||7.5, gmin:parseFloat(gmin)||4, gmax:parseFloat(gmax)||12,
    size_in:parseFloat(size_in)||2, min_gal:parseInt(min_gal,10)||10, bioload:parseInt(bioload,10)||2,
    level:level||'Beginner', note:note||'', zone:zone||'mid', activity:activity||'medium', custom:true};
  sv(d);
}
function gid() { return Date.now().toString(36) + Math.random().toString(36).slice(2,6); }
function at() { return localStorage.getItem('aq_at') || ''; }
function sat(id) { localStorage.setItem('aq_at', id); }
function pn(v) {
  if (v === '' || v === null || v === undefined) return null;
  var n = parseFloat(v);
  return isNaN(n) ? null : n;
}
// UIA (un-ionized ammonia, the toxic fraction) derived from TAN, pH, and temperature.
// Uses exact pKa formula: pKa = 0.09018 + 2729.92 / T_kelvin
// Falls back to 25°C when temperature is not logged.
function calc_uia(tan, ph, temp_f) {
  if (tan === null || tan === undefined || ph === null || ph === undefined) return null;
  var tc = (temp_f !== null && temp_f !== undefined) ? (temp_f - 32) * 5 / 9 : 25;
  var tk = tc + 273.15;
  var pka = 0.09018 + 2729.92 / tk;
  var frac = 1 / (1 + Math.pow(10, pka - ph));
  return Math.round(tan * frac * 10000) / 10000;
}
function uia_temp_defaulted(temp_f) { return temp_f === null || temp_f === undefined; }
function mk_uia_cell(tan, ph, temp_f, prev_tan, prev_ph, prev_tf) {
  var v = calc_uia(tan, ph, temp_f);
  if (v === null) return '<td>&mdash;</td>';
  var pv = calc_uia(prev_tan, prev_ph, prev_tf);
  var col = wlog_cls('uia', v);
  var lbl = wlog_lbl('uia', v);
  var arr = wlog_arrow(v, pv);
  var assumed = uia_temp_defaulted(temp_f);
  return '<td style="color:' + col + ';font-weight:600">' + v + arr +
         (assumed ? '<sup style="color:var(--muted);font-weight:400;font-size:9px"> *25</sup>' : '') +
         '<br><span style="font-size:10px;font-weight:400;color:var(--muted)">' + lbl + '</span></td>';
}

// ===== UNIT CONVERSION =====
function g2l(g) { return Math.round(g * 3.78541 * 10) / 10; }

// ===== UNIT PREFERENCES =====
function get_pref() {
  try { var p = JSON.parse(localStorage.getItem('aq_pref')); return (p && p.temp) ? p : {temp:'C',vol:'L'}; }
  catch(e) { return {temp:'C',vol:'L'}; }
}
function sv_pref(p) { localStorage.setItem('aq_pref', JSON.stringify(p)); sv(ld()); }
function t_lbl() { return get_pref().temp === 'C' ? '\xB0C' : '\xB0F'; }
function v_lbl() { return get_pref().vol === 'L' ? 'L' : 'gal'; }
// stored \xB0F value → display value
function d_t(f) { if (f === null || f === undefined) return null; return get_pref().temp === 'C' ? Math.round((f - 32) * 5/9 * 10) / 10 : f; }
// stored gallons → display value
function d_v(g) { if (!g) return 0; return get_pref().vol === 'L' ? Math.round(g * 3.78541 * 10) / 10 : g; }
// user input temp → stored \xB0F
function inp_t(v) { var n = parseFloat(v); if (isNaN(n)) return null; return get_pref().temp === 'C' ? Math.round((n * 9/5 + 32) * 10) / 10 : n; }
// two volume fields in preference order (gal_val and lit_val are existing values or '' for new)
function vol_flds(gv, lv) {
  var pl = get_pref().vol === 'L';
  var gf = fg('Gallons', '<input type="number" name="gal" step="0.1" value="' + (gv !== undefined ? gv : '') + '" placeholder="e.g. 20"' + (pl ? '' : ' required') + ' oninput="this.form.lit.value=Math.round(this.value*3.78541*10)/10">');
  var lf = fg('Litres',  '<input type="number" name="lit" step="0.1" value="' + (lv !== undefined ? lv : '') + '" placeholder="e.g. 75.7"' + (pl ? ' required' : '') + ' oninput="this.form.gal.value=Math.round(this.value/3.78541*10)/10">');
  return pl ? lf + gf : gf + lf;
}
// stored GPH → display flow value; LPH when vol pref is L
function d_fl(gph) { return get_pref().vol === 'L' ? Math.round(gph * 3.78541) : gph; }
function fl_lbl() { return get_pref().vol === 'L' ? 'LPH' : 'GPH'; }
// user input flow → stored GPH
function inp_fl(v) { var n = parseFloat(v) || 0; return get_pref().vol === 'L' ? Math.round(n / 3.78541) : n; }

// ===== TANKS =====
function add_tank(name, gal, setup, notes, rt_min, rt_max, len_cm, wid_cm, ht_cm, tank_type, salt_subtype, is_qt) {
  var d = ld(), g = parseFloat(gal) || 0;
  var t = {id:gid(), name:name, gallons:g, liters:g2l(g), setup_date:setup, notes:notes||'',
           room_tmin: rt_min ? parseFloat(rt_min) : null,
           room_tmax: rt_max ? parseFloat(rt_max) : null,
           length_cm: len_cm ? parseFloat(len_cm) : null,
           width_cm:  wid_cm ? parseFloat(wid_cm) : null,
           height_cm: ht_cm  ? parseFloat(ht_cm)  : null,
           tank_type: tank_type || 'fresh',
           salt_subtype: salt_subtype || 'fowlr',
           is_qt: !!is_qt,
           substrate_liters: 0};
  d.tanks.push(t); sv(d); sat(t.id); return t.id;
}
function upd_tank(id, name, gal, setup, notes, rt_min, rt_max, show_feed_log, len_cm, wid_cm, ht_cm, tank_type, salt_subtype, sched, is_qt) {
  var d = ld(), g = parseFloat(gal) || 0;
  d.tanks = d.tanks.map(function(t) {
    if (t.id !== id) return t;
    var upd = Object.assign({}, t, {
      name:name, gallons:g, liters:g2l(g), setup_date:setup, notes:notes||'',
      room_tmin: rt_min ? parseFloat(rt_min) : null,
      room_tmax: rt_max ? parseFloat(rt_max) : null,
      show_feed_log: !!show_feed_log,
      length_cm: len_cm ? parseFloat(len_cm) : null,
      width_cm:  wid_cm ? parseFloat(wid_cm) : null,
      height_cm: ht_cm  ? parseFloat(ht_cm)  : null,
      tank_type: tank_type || t.tank_type || 'fresh',
      salt_subtype: salt_subtype || t.salt_subtype || 'fowlr',
      is_qt: !!is_qt
    });
    if (sched) {
      upd.sched_light_on  = sched.light_on;
      upd.sched_light_off = sched.light_off;
      upd.sched_co2_on    = sched.co2_on;
      upd.sched_co2_off   = sched.co2_off;
      upd.sched_air_on    = sched.air_on;
      upd.sched_air_off   = sched.air_off;
    }
    return upd;
  });
  sv(d);
}
function upd_tank_sched(id, sched) {
  var d = ld();
  d.tanks = d.tanks.map(function(t) {
    if (t.id !== id) return t;
    return Object.assign({}, t, {
      sched_light_on:  sched.light_on,
      sched_light_off: sched.light_off,
      sched_co2_on:    sched.co2_on,
      sched_co2_off:   sched.co2_off,
      sched_air_on:    sched.air_on,
      sched_air_off:   sched.air_off
    });
  });
  sv(d);
}
function del_tank(id) {
  var d = ld();
  d.tanks = d.tanks.filter(function(x) { return x.id !== id; });
  ['equip','plants','stock','tasks','water','feeding','ferts','reservoirs','maint_log','treatment_log'].forEach(function(k) {
    if (d[k]) d[k] = d[k].filter(function(x) { return x.tank_id !== id; });
  });
  // clear qt_dest_id references in stock from other tanks pointing to this tank
  if (d.stock) d.stock = d.stock.map(function(s) {
    return s.qt_dest_id === id ? Object.assign({}, s, {qt_dest_id: null}) : s;
  });
  sv(d);
  sat(d.tanks.length ? d.tanks[0].id : '');
}

// ===== TREATMENT LOG =====
function add_treatment_log(tid, date, disease, medication, dosage, duration_days, status, notes, cost) {
  var d = ld();
  var entry = {id:gid(), tank_id:tid, date:date, disease:disease||'', medication:medication||'', dosage:dosage||'', duration_days:parseInt(duration_days)||0, status:status||'Active', notes:notes||''};
  if (cost) entry.cost = parseFloat(cost) || 0;
  d.treatment_log.push(entry);
  sv(d);
}
function del_treatment_log(id) {
  var d = ld(); d.treatment_log = d.treatment_log.filter(function(x){return x.id!==id;}); sv(d); r_wlog();
}
function open_treat_modal(tid, disease_name) {
  var td = today_str();
  var disease_opts = Object.keys(_dis).map(function(k){ return _dis[k].name; }).sort();
  var pre = disease_name || '';
  om('<div class="mtitle">Log Treatment</div>' +
    '<form class="mform" onsubmit="sub_save_treatment(event)">' +
    '<input type="hidden" name="tid" value="' + tid + '">' +
    fg('Date started', '<input type="date" name="date" value="' + td + '" required>') +
    fg('Disease / Condition', '<input type="text" name="disease" value="' + esc(pre) + '" list="disease_list_dl" placeholder="e.g. Ich, Fin Rot" required>' +
       '<datalist id="disease_list_dl">' + disease_opts.map(function(n){ return '<option value="' + esc(n) + '">'; }).join('') + '</datalist>') +
    fg('Medication used', '<input type="text" name="medication" placeholder="e.g. Malachite green, Oxytetracycline">') +
    fg('Dosage', '<input type="text" name="dosage" placeholder="e.g. 1 tsp per 10 L, 1 tablet per 40 L">') +
    fg('Duration (days)', '<input type="number" name="duration_days" min="1" placeholder="e.g. 7">') +
    fg('Status', '<select name="status"><option>Active</option><option>Resolved</option><option>Ongoing</option><option>Worsened</option></select>') +
    fg('Notes', '<input type="text" name="notes" placeholder="Optional — observations, outcome">') +
    fgh('Cost (' + (get_pref().currency || '₹') + ') <span style="font-weight:400;color:var(--muted)">(optional)</span>', '<input type="number" name="cost" min="0" step="0.01" placeholder="0.00">') +
    '<div class="mact"><button type="button" class="btn bg" onclick="cm()">Cancel</button>' +
    '<button type="submit" class="btn bp">Save</button></div></form>');
}
function sub_save_treatment(e) {
  e.preventDefault(); var f = e.target;
  add_treatment_log(f.tid.value, f.date.value, f.disease.value, f.medication.value, f.dosage.value, f.duration_days.value, f.status.value, f.notes.value, f.cost ? f.cost.value : '');
  cm(); r_wlog();
}

// ===== FEEDING LOG =====
function add_feeding(tid, food_type, amt, notes) {
  var d = ld(), now = new Date();
  d.feeding.push({id:gid(), tank_id:tid, date:today_str(), ts:now.getTime(), food_type:food_type||'', amt:amt||'', notes:notes||''});
  sv(d);
}
function del_feeding(id) {
  if (!confirm('Delete this feeding entry? Cannot be undone.')) return;
  var d = ld(); d.feeding = d.feeding.filter(function(x){return x.id!==id;}); sv(d); r_wlog(); r_dash();
}
function open_feed_modal(tid) {
  var td = today_str();
  var food_opts = ['Flakes','Pellets','Frozen','Live food','Wafers / Tablets','Gel food','Vegetables','Other'];
  var amt_opts  = ['Small pinch','Regular amount','Large portion'];
  om('<div class="mtitle">Log Feeding</div>' +
    '<form class="mform" onsubmit="sub_save_feeding(event)">' +
    '<input type="hidden" name="tid" value="' + tid + '">' +
    fg('Date', '<input type="date" name="date" value="' + td + '" required>') +
    fg('Food type', '<select name="food_type"><option value="">— select —</option>' +
      food_opts.map(function(f){ return '<option>' + f + '</option>'; }).join('') + '</select>') +
    fg('Amount', '<select name="amt"><option value="">— select —</option>' +
      amt_opts.map(function(a){ return '<option>' + a + '</option>'; }).join('') + '</select>') +
    fg('Notes', '<input type="text" name="notes" placeholder="Optional">') +
    '<div class="mact"><button type="button" class="btn bg" onclick="cm()">Cancel</button>' +
    '<button type="submit" class="btn bp">Save</button></div></form>');
}
function sub_save_feeding(e) {
  e.preventDefault(); var f = e.target;
  add_feeding(f.tid.value, f.food_type.value, f.amt.value, f.notes.value);
  cm(); r_wlog(); r_dash();
}
function last_feeding(tid) {
  var d = ld();
  var f = d.feeding.filter(function(x){ return x.tank_id === tid; });
  if (!f.length) return null;
  return f.sort(function(a,b){ return b.ts - a.ts; })[0];
}
function feedings_today(tid) {
  var d = ld(), today = today_str();
  return d.feeding.filter(function(x){ return x.tank_id === tid && x.date === today; }).length;
}
function ts_ago(ts) {
  var diff = Date.now() - ts;
  var mins = Math.floor(diff / 60000);
  if (mins < 60) return mins + 'm ago';
  var hrs = Math.floor(diff / 3600000);
  if (hrs < 24) return hrs + 'h ago';
  return Math.floor(diff / 86400000) + 'd ago';
}

// ===== NITROGEN CYCLE TRACKER =====
function cycle_status(tid) {
  var d = ld(), entries = get_water(tid);
  var tank = d.tanks.find(function(t){ return t.id === tid; }) || {};
  var chk = tank.setup_chk || {};
  var has_fish = d.stock.filter(function(s){ return s.tank_id === tid; }).length > 0;
  var is_soil_start = tank.startup_method === 'dark' || tank.startup_method === 'dry';
  var has_source = has_fish || chk.cycle_src || is_soil_start;

  if (!entries.length) {
    if (!has_source) return {phase:0, pct:5, label:'Not started', color:'#9ca3af', test_freq:null, desc:'Add an ammonia source (pure ammonia, fish food, or a few hardy starter fish) and log your first water test to begin tracking.'};
    return {phase:0, pct:15, label:'Cycling', color:'#4db8d4', test_freq:2, desc:'Ammonia source detected (fish or manual). Log your first water test to start tracking cycle progress.'};
  }
  var last = entries[entries.length - 1];
  var nh3 = last.ammonia, no2 = last.nitrite, no3 = last.nitrate;
  if (nh3 === null && no2 === null) return {phase:0, pct:10, label:'Monitoring', color:'#9ca3af', test_freq:3, desc:'Log ammonia and nitrite readings to track cycle progress.'};
  var reef_note = is_reef(tid) ? ' Reef target: nitrate below 5 ppm before adding corals.' : '';
  if (nh3 !== null && nh3 <= 0.25 && no2 !== null && no2 <= 0.25 && no3 !== null && no3 > 0) return {phase:4, pct:100, label:'Cycle complete!', color:'#3ab87a', test_freq:null, desc:'NH3 and NO2 are at 0 ppm, nitrate detected. Your tank is ready. Add fish slowly — 2-3 at a time, wait 1-2 weeks between additions.' + reef_note};
  // Pattern: NO2 spike seen in any prior entry, now both NH3 and NO2 are back to safe levels
  var prior = entries.slice(0, entries.length - 1);
  var had_no2_spike = prior.some(function(e){ return e.nitrite !== null && e.nitrite > 0; });
  var had_nh3_spike = entries.some(function(e){ return e.ammonia !== null && e.ammonia > 0; });
  var no2_clear = no2 !== null && no2 <= 0.25;
  // If NH3 was ever elevated, require it to be logged and resolved; if never tested, don't block on it
  var nh3_clear = had_nh3_spike ? (nh3 !== null && nh3 <= 0.25) : true;
  if (had_no2_spike && no2_clear && nh3_clear) return {phase:4, pct:100, label:'Cycle complete!', color:'#3ab87a', test_freq:null, desc:'Nitrite spike detected in your history and now resolved — this is the classic cycle pattern. Test and log nitrate to confirm it is building up. Do a 30-50% water change before adding your first fish.' + reef_note};
  if (nh3 !== null && nh3 <= 0.5 && no2 !== null && no2 > 0) return {phase:3, pct:75, label:'Almost there', color:'#e8a838', test_freq:2, desc:'Ammonia is falling and nitrite-eating bacteria are multiplying. Keep testing every 2-3 days. 1-2 more weeks typically.'};
  if (no2 !== null && no2 > 0) return {phase:2, pct:50, label:'Nitrite spike', color:'#e05252', test_freq:2, desc:'Ammonia-eating bacteria are established. Nitrite-eating bacteria are growing now. Both are still toxic — do not add fish. Avoid large water changes.'};
  if (nh3 !== null && nh3 > 0) return {phase:1, pct:25, label:'Ammonia spike', color:'#e8a838', test_freq:2, desc:'Beneficial bacteria are starting to colonise the filter. This is normal. Do NOT do water changes yet. Test every 2-3 days and wait.'};
  return {phase:0, pct:10, label:'Monitoring', color:'#9ca3af', test_freq:3, desc:'Keep logging water tests to track cycle progress.'};
}
function mark_cycled(tid) {
  var d = ld();
  d.tanks = d.tanks.map(function(t){ return t.id === tid ? Object.assign({}, t, {cycled:true}) : t; });
  sv(d); r_dash();
}
function save_cycle_method(method) {
  var d = ld();
  d.tanks = d.tanks.map(function(t) {
    if (t.id !== at()) return t;
    var chk = Object.assign({}, t.setup_chk || {});
    chk.cycle_method = method;
    return Object.assign({}, t, {setup_chk: chk});
  });
  sv(d); r_dash();
}
function upd_checklist(tid, key, val) {
  var d = ld();
  d.tanks = d.tanks.map(function(t) {
    if (t.id !== tid) return t;
    var chk = Object.assign({}, t.setup_chk || {});
    chk[key] = val;
    return Object.assign({}, t, {setup_chk: chk});
  });
  sv(d); r_dash();
}
function dismiss_setup(tid) {
  var d = ld();
  d.tanks = d.tanks.map(function(t){ return t.id === tid ? Object.assign({}, t, {setup_dismissed:true}) : t; });
  sv(d); r_dash();
}

// ===== EQUIPMENT =====
function add_equip(tid, type, name, brand, notes, config, cost) {
  var d = ld();
  var entry = {id:gid(), tank_id:tid, type:type, name:name, brand:brand||'', notes:notes||'', config:config||{}};
  if (cost) entry.cost = parseFloat(cost) || 0;
  d.equip.push(entry);
  sv(d);
}
function upd_equip(id, type, name, brand, notes, config, cost) {
  var d = ld();
  d.equip = d.equip.map(function(e) {
    var upd = {type:type, name:name, brand:brand||'', notes:notes||'', config:config||{}};
    if (cost) upd.cost = parseFloat(cost) || 0;
    return e.id === id ? Object.assign({}, e, upd) : e;
  });
  sv(d);
}
function del_equip(id) {
  var d = ld(), item = d.equip.find(function(x){return x.id===id;});
  if (!confirm('Delete "' + (item ? item.name : 'this equipment') + '"? Cannot be undone.')) return;
  d.equip = d.equip.filter(function(x){return x.id!==id;}); sv(d);
}
function mark_equip_svc(eid) {
  var d = ld();
  d.equip = d.equip.map(function(e) {
    if (e.id !== eid) return e;
    return Object.assign({}, e, {config: Object.assign({}, e.config || {}, {svc_last: today_str()})});
  });
  sv(d); r_maint();
}

function eq_cfg_txt(eq) {
  var cfg = eq.config || {};
  if (eq.type === 'Light') {
    var w = cfg.watts ? cfg.watts + 'W' : '';
    var s = cfg.spectrum || '';
    var h = cfg.hours ? cfg.hours + 'h/day' : '';
    return [w, s, h].filter(function(x){return x;}).join(', ') || '-';
  }
  if (eq.type === 'Filter') {
    var g = cfg.flow_gph ? d_fl(cfg.flow_gph) + ' ' + fl_lbl() : '';
    var st = cfg.style || '';
    return [g, st].filter(function(x){return x;}).join(', ') || '-';
  }
  if (eq.type === 'CO2 System') {
    var ct = cfg.co2_type || '';
    var ch = cfg.hours ? cfg.hours + 'h/day' : '';
    var cb = cfg.bps ? cfg.bps + ' BPS' : '';
    return [ct, ch, cb].filter(function(x){return x;}).join(', ') || '-';
  }
  if (eq.type === 'CO2 Drop Checker') {
    var sol = cfg.dc_solution || '';
    var col = cfg.dc_color || '';
    return [sol, col].filter(function(x){return x;}).join(', ') || '-';
  }
  if (eq.type === 'Heater') {
    var hw = cfg.watts ? cfg.watts + 'W' : '';
    var ht = cfg.heater_type || '';
    return [hw, ht].filter(function(x){return x;}).join(', ') || '-';
  }
  if (eq.type === 'Substrate') {
    return cfg.substrate_liters ? cfg.substrate_liters + ' L' : '-';
  }
  return '-';
}
function get_heater_watts(tid) {
  var d = ld(), total = 0;
  d.equip.filter(function(x){ return x.tank_id === tid && x.type === 'Heater' && x.config && x.config.watts; })
    .forEach(function(h){ total += (h.config.watts || 0); });
  return total;
}

// ===== PLANTS =====
function add_plant(tid, plant_id, pname, qty, added, notes) {
  var d = ld();
  d.plants.push({id:gid(), tank_id:tid, plant_id:plant_id||'', name:pname, qty:parseInt(qty)||1, added_date:added, notes:notes||''});
  sv(d);
}
function del_plant(id) {
  var d = ld(), item = d.plants.find(function(x){return x.id===id;});
  if (!confirm('Delete "' + (item ? item.name : 'this plant') + '"? Cannot be undone.')) return;
  d.plants = d.plants.filter(function(x){return x.id!==id;}); sv(d);
}
function do_edit_plant(id) {
  var d = ld(), p = d.plants.find(function(x){return x.id===id;}); if (!p) return;
  om('<div class="mtitle">Edit Plant</div>' +
    '<form onsubmit="sub_edit_plant(event)">' +
    '<input type="hidden" name="pid" value="' + p.id + '">' +
    fg('Plant', '<input type="text" value="' + esc(p.name) + '" disabled style="color:var(--muted)">') +
    fg('Quantity', '<input type="number" name="qty" min="1" value="' + p.qty + '" required>') +
    fg('Notes', '<input type="text" name="notes" value="' + esc(p.notes) + '">') +
    '<div class="mact"><button type="button" class="btn bg" onclick="cm()">Cancel</button><button type="submit" class="btn bp">Save</button></div>' +
    '</form>');
}
function sub_edit_plant(e) {
  e.preventDefault(); var f = e.target, d = ld();
  d.plants = d.plants.map(function(p) {
    if (p.id !== f.pid.value) return p;
    return Object.assign({}, p, {qty:parseInt(f.qty.value)||1, notes:f.notes.value});
  });
  sv(d); cm(); r_life();
}

// ===== LIVESTOCK =====
function add_stock(tid, sid, dname, qty, added, notes, male, female, cost) {
  var d = ld();
  var entry = {id:gid(), tank_id:tid, species_id:sid, display_name:dname||(get_sp(d)[sid]?get_sp(d)[sid].name:sid), qty:parseInt(qty)||1, added_date:added, notes:notes||''};
  if (male !== undefined && male !== '') entry.male = parseInt(male) || 0;
  if (female !== undefined && female !== '') entry.female = parseInt(female) || 0;
  if (cost) entry.cost = parseFloat(cost) || 0;
  d.stock.push(entry); sv(d); return entry.id;
}
function del_stock(id) {
  var d = ld(), item = d.stock.find(function(x){return x.id===id;});
  if (!confirm('Delete "' + (item ? item.display_name : 'this livestock') + '"? Cannot be undone.')) return;
  d.stock = d.stock.filter(function(x){return x.id!==id;}); sv(d);
}
function do_edit_stock(id) {
  var d = ld(), s = d.stock.find(function(x){return x.id===id;}); if (!s) return;
  var sp = get_sp(d)[s.species_id];
  var gender_row = sp && sp.breeds
    ? fg('Gender (optional)', '<div style="display:flex;gap:8px;align-items:center"><input type="number" name="male" min="0" placeholder="Males" value="' + (s.male || '') + '" style="width:80px" oninput="upd_gender_qty()"><span style="color:var(--muted)">M /</span><input type="number" name="female" min="0" placeholder="Females" value="' + (s.female || '') + '" style="width:80px" oninput="upd_gender_qty()"><span style="color:var(--muted)">F</span></div>')
    : '';
  om('<div class="mtitle">Edit Livestock</div>' +
    '<form onsubmit="sub_edit_stock(event)">' +
    '<input type="hidden" name="sid" value="' + s.id + '">' +
    fg('Species', '<input type="text" value="' + esc(sp ? sp.name : s.species_id) + '" disabled style="color:var(--muted)">') +
    fg('Display Name', '<input type="text" name="dname" value="' + esc(s.display_name) + '">') +
    fg('Quantity', '<input type="number" name="qty" min="1" value="' + s.qty + '" required oninput="chk_gender_qty_warn()">') +
    gender_row +
    '<div id="gender_qty_warn" style="display:none;background:#fde0e0;border-radius:5px;padding:6px 10px;font-size:12px;color:#a01818;margin-bottom:6px"></div>' +
    fg('Notes', '<input type="text" name="notes" value="' + esc(s.notes) + '">') +
    fgh('Cost (' + (get_pref().currency || '₹') + ') <span style="font-weight:400;color:var(--muted)">(optional)</span>', '<input type="number" name="cost" min="0" step="0.01" value="' + (s.cost || '') + '" placeholder="0.00">') +
    '<div class="mact"><button type="button" class="btn bg" onclick="cm()">Cancel</button><button type="submit" class="btn bp">Save</button></div>' +
    '</form>');
}
function sub_edit_stock(e) {
  e.preventDefault(); var f = e.target, d = ld();
  var m = f.male ? (parseInt(f.male.value) || 0) : 0;
  var fm = f.female ? (parseInt(f.female.value) || 0) : 0;
  var qty = parseInt(f.qty.value) || 1;
  if ((m > 0 || fm > 0) && m + fm !== qty) {
    alert(m + 'M + ' + fm + 'F = ' + (m+fm) + ', but Quantity is ' + qty + '. Please make them match.');
    return;
  }
  d.stock = d.stock.map(function(s) {
    if (s.id !== f.sid.value) return s;
    var upd = {qty:qty, display_name:f.dname.value||s.display_name, notes:f.notes.value};
    if (f.male && f.male.value !== '') upd.male = m;
    if (f.female && f.female.value !== '') upd.female = fm;
    if (f.cost && f.cost.value) upd.cost = parseFloat(f.cost.value) || 0;
    return Object.assign({}, s, upd);
  });
  sv(d); cm(); r_life(); r_dash();
}

// ===== FERTILIZERS =====
var _cal_year = null, _cal_month = null, _cal_sel = null;
function add_fert(tid, preset, name, notes, automated, dose_ml) {
  var d = ld();
  var dm = parseFloat(dose_ml) || 0;
  var entry = {id:gid(), tank_id:tid, preset:preset, name:name, notes:notes||'', automated:!!automated};
  if (dm) entry.dose_ml = dm;
  if (!automated) {
    var task_name = 'Dose ' + name + (dm ? ' — ' + dm + ' ml' : '');
    var new_id = gid();
    var nd = next_due(today_str(), 7);
    if (!d.tasks) d.tasks = [];
    d.tasks.push({id:new_id, tank_id:tid, type:'Fertilizer', name:task_name, freq:7, dow:null, last_done:today_str(), next_due:nd, notes:'Fertilizer dose', notify:'on_day', notify_min:480});
    entry.task_id = new_id;
  }
  d.ferts.push(entry);
  sv(d); r_life();
}
function del_fert(id) {
  var d = ld();
  var fert = d.ferts.find(function(x){return x.id===id;});
  var in_res = (d.reservoirs||[]).filter(function(r){
    return (r.ingredients||[]).some(function(ing){return ing.fert_id===id;});
  });
  var msg = 'Delete this fertilizer?';
  if (in_res.length) msg += ' It is used in ' + in_res.length + ' reservoir(s): ' + in_res.map(function(r){return r.name;}).join(', ') + '. It will be removed from those recipes too.';
  msg += ' Cannot be undone.';
  if (!confirm(msg)) return;
  if (fert && fert.task_id) d.tasks = d.tasks.filter(function(x){return x.id!==fert.task_id;});
  d.ferts = d.ferts.filter(function(x){return x.id!==id;});
  d.reservoirs = (d.reservoirs||[]).map(function(r){
    return Object.assign({}, r, {ingredients: (r.ingredients||[]).filter(function(ing){return ing.fert_id!==id;})});
  });
  sv(d); r_life();
}
function do_edit_fert(id) {
  var d = ld(), f = d.ferts.find(function(x){return x.id===id;}); if (!f) return;
  om('<div class="mtitle">Edit Fertilizer</div>' +
    '<form onsubmit="sub_edit_fert(event)">' +
    '<input type="hidden" name="fid" value="' + f.id + '">' +
    fg('Name', '<input type="text" name="name" value="' + esc(f.name) + '" required>') +
    fgh('Dose (ml)', '<input type="number" name="dose_ml" min="0" step="0.1" value="' + (f.dose_ml||'') + '" placeholder="e.g. 5">', 'Amount dosed each time') +
    fg('Notes', '<input type="text" name="notes" value="' + esc(f.notes) + '">') +
    '<div class="fg"><label style="display:flex;align-items:center;gap:8px;font-size:13px;cursor:pointer">' +
    '<input type="checkbox" name="auto_enabled" style="width:16px;height:16px"' + (f.automated ? ' checked' : '') + '> Automated — use in dosing reservoir</label></div>' +
    '<div class="mact"><button type="button" class="btn bg" onclick="cm()">Cancel</button><button type="submit" class="btn bp">Save</button></div>' +
    '</form>');
}
function sub_edit_fert(e) {
  e.preventDefault(); var f = e.target, d = ld();
  var now_auto = !!(f.auto_enabled && f.auto_enabled.checked);
  var new_dose = parseFloat(f.dose_ml && f.dose_ml.value) || 0;
  var orig = d.ferts.find(function(x){ return x.id === f.fid.value; });
  d.ferts = d.ferts.map(function(x) {
    if (x.id !== f.fid.value) return x;
    var upd = Object.assign({}, x, {name:f.name.value, notes:f.notes.value, automated:now_auto});
    if (new_dose) upd.dose_ml = new_dose; else delete upd.dose_ml;
    if (now_auto && x.task_id) upd.task_id = null;
    return upd;
  });
  if (orig && now_auto && orig.task_id) {
    d.tasks = (d.tasks||[]).filter(function(t){ return t.id !== orig.task_id; });
  }
  if (orig && orig.task_id && !now_auto) {
    var new_task_name = 'Dose ' + f.name.value + (new_dose ? ' — ' + new_dose + ' ml' : '');
    d.tasks = (d.tasks||[]).map(function(t){
      return t.id === orig.task_id ? Object.assign({}, t, {name: new_task_name}) : t;
    });
  }
  // switching from automated (no task_id) to manual — create a new task
  if (orig && !now_auto && !orig.task_id) {
    var new_tid = gid();
    var new_tname = 'Dose ' + f.name.value + (new_dose ? ' — ' + new_dose + ' ml' : '');
    if (!d.tasks) d.tasks = [];
    d.tasks.push({id:new_tid, tank_id:orig.tank_id, type:'Fertilizer', name:new_tname, freq:7, dow:null, last_done:today_str(), next_due:next_due(today_str(), 7), notes:'Fertilizer dose', notify:'on_day', notify_min:480});
    d.ferts = d.ferts.map(function(x){ return x.id === orig.id ? Object.assign({}, x, {task_id:new_tid}) : x; });
  }
  sv(d); cm(); r_life();
}
function upd_fert_name(sel) {
  var fp = _fert[sel.value];
  var nm = document.querySelector('[name="fert_name"]');
  if (fp && nm) nm.value = fp.name;
}
function upd_salt_fert_name(sel) {
  var nm = document.querySelector('[name="fert_name"]');
  if (nm) nm.value = sel.value;
}
// Returns notify_min (minutes since midnight) from a task, handling old notify_hour format
function get_notify_min(t) {
  if (t && t.notify_min != null) return t.notify_min;
  return (t && t.notify_hour != null ? t.notify_hour : 8) * 60;
}
// Builds <option> elements for the time picker: 6:00 AM to 11:30 PM in 30-min steps, plus 12:00 AM
function mk_time_opts(cur_min) {
  var opts = '';
  for (var m = 360; m <= 1410; m += 30) {
    var h = Math.floor(m / 60), mn = m % 60;
    var h12 = h > 12 ? h - 12 : h;
    var lbl = h12 + ':' + (mn === 0 ? '00' : '30') + ' ' + (h < 12 ? 'AM' : 'PM');
    opts += '<option value="' + m + '"' + (m === cur_min ? ' selected' : '') + '>' + lbl + '</option>';
  }
  opts += '<option value="0"' + (cur_min === 0 ? ' selected' : '') + '>12:00 AM</option>';
  return opts;
}
function do_add_fert() {
  var tid = at(), salt = is_salt(tid);
  var lbl = salt ? 'Additive' : 'Fertilizer';
  var frm_id = 'fert_frm';
  var inner = '';
  if (salt) {
    var salt_types = ['Calcium (Two-Part A)','Alkalinity / Buffer (Two-Part B)','Magnesium','Kalkwasser','Trace Elements','Amino Acids','Coral Food','Probiotic Bacteria','Nitrifying Bacteria','GFO (Phosphate Remover)','Activated Carbon','Reef Salt','Iodine','Strontium','Potassium','Custom Additive'];
    var salt_opts = salt_types.map(function(t){ return '<option value="' + t + '">' + t + '</option>'; }).join('');
    inner = '<om-row>' + fg('Type', '<select name="fert_preset" onchange="upd_salt_fert_name(this)">' + salt_opts + '</select>') + '</om-row>' +
      fg('Name', '<input type="text" name="fert_name" value="' + esc(salt_types[0]) + '" required>') +
      fgh('Dose (ml)', '<input type="number" name="fert_dose_ml" min="0" step="0.1" placeholder="e.g. 5">', 'Amount dosed each time — used in task reminders') +
      fg('Notes', '<input type="text" name="fert_notes" placeholder="Brand, dose notes (optional)">') +
      '<div class="fg"><label style="display:flex;align-items:center;gap:8px;font-size:13px;cursor:pointer">' +
      '<input type="checkbox" name="auto_enabled" style="width:16px;height:16px"> Automated — use in dosing reservoir</label></div>';
  } else {
    var opts = Object.keys(_fert).map(function(k) {
      return '<option value="' + k + '">' + _fert[k].name + '</option>';
    }).join('');
    inner = fg('Preset', '<select name="fert_preset" onchange="upd_fert_name(this)">' + opts + '</select>') +
      fg('Name', '<input type="text" name="fert_name" value="' + esc(_fert[Object.keys(_fert)[0]].name) + '" required>') +
      fgh('Dose (ml)', '<input type="number" name="fert_dose_ml" min="0" step="0.1" placeholder="e.g. 5">', 'Amount dosed each time — used in task reminders') +
      fg('Notes', '<input type="text" name="fert_notes" placeholder="Optional">') +
      '<div class="fg"><label style="display:flex;align-items:center;gap:8px;font-size:13px;cursor:pointer">' +
      '<input type="checkbox" name="auto_enabled" style="width:16px;height:16px"> Automated — use in dosing reservoir</label></div>';
  }
  om('<div class="mtitle">Add ' + lbl + '</div>' +
    '<form id="' + frm_id + '" onsubmit="event.preventDefault();sub_fert()">' +
    inner +
    '<div class="mact"><button type="button" class="btn bg" onclick="cm()">Cancel</button><button type="submit" class="btn bp">Add ' + lbl + '</button></div>' +
    '</form>');
}
function sub_fert() {
  var f = document.getElementById('fert_frm');
  add_fert(at(), f.fert_preset.value, f.fert_name.value.trim(), f.fert_notes.value.trim(), f.auto_enabled && f.auto_enabled.checked, f.fert_dose_ml && f.fert_dose_ml.value);
  cm();
}

// ===== MAINTENANCE =====
function next_due(last, freq) {
  var d = new Date(last + 'T00:00:00');
  d.setDate(d.getDate() + parseInt(freq));
  return fmt_local_date(d);
}
function next_due_dow(from_date, dow) {
  // find next date after from_date that falls on one of the days in dow (0=Sun..6=Sat)
  var d = new Date(from_date + 'T00:00:00');
  d.setDate(d.getDate() + 1);
  for (var i = 0; i < 7; i++) {
    if (dow.indexOf(d.getDay()) !== -1) return fmt_local_date(d);
    d.setDate(d.getDate() + 1);
  }
  return from_date;
}
function day_diff(a, b) {
  return Math.round((new Date(a+'T00:00:00') - new Date(b+'T00:00:00')) / 86400000);
}
function count_dose_days(from_str, to_str, dow) {
  if (!dow || !dow.length) return day_diff(to_str, from_str);
  var count = 0;
  var cur = new Date(from_str + 'T00:00:00');
  var end = new Date(to_str + 'T00:00:00');
  cur.setDate(cur.getDate() + 1);
  while (cur <= end) { if (dow.indexOf(cur.getDay()) !== -1) count++; cur.setDate(cur.getDate() + 1); }
  return count;
}
function doses_to_cal_days(doses, dow) {
  if (!doses || doses <= 0) return 0;
  if (!dow || !dow.length) return doses;
  var count = 0, cal = 0;
  var d = new Date(); d.setHours(0,0,0,0); d.setDate(d.getDate() + 1);
  while (count < doses && cal < 730) { if (dow.indexOf(d.getDay()) !== -1) count++; cal++; d.setDate(d.getDate() + 1); }
  return cal;
}
function fmt_dose_sched(r) {
  var names = ['Sun','Mon','Tue','Wed','Thu','Fri','Sat'];
  if (r.dose_dow && r.dose_dow.length) return r.daily_dose_ml + ' ml on ' + r.dose_dow.map(function(i){ return names[i]; }).join('/');
  return r.daily_dose_ml + ' ml/day';
}
function mk_dow_btns(active_days) {
  var days = ['Sun','Mon','Tue','Wed','Thu','Fri','Sat'];
  return '<div style="display:flex;gap:6px;flex-wrap:wrap">' +
    days.map(function(day, i) {
      var on = active_days && active_days.indexOf(i) !== -1;
      return '<button type="button" data-dow-btn data-day="' + i + '" data-on="' + (on?'1':'0') + '" onclick="tog_dow_btn(this)" style="padding:5px 11px;border-radius:16px;border:1px solid ' + (on?'#3a7bd5':'#ccc') + ';background:' + (on?'#3a7bd5':'#f5f5f5') + ';color:' + (on?'#fff':'#333') + ';cursor:pointer;font-size:13px">' + day + '</button>';
    }).join('') +
  '</div>';
}
function tog_dow_btn(btn) {
  var on = btn.dataset.on !== '1';
  btn.dataset.on = on ? '1' : '0';
  btn.style.background = on ? '#3a7bd5' : '#f5f5f5';
  btn.style.color = on ? '#fff' : '#333';
  btn.style.borderColor = on ? '#3a7bd5' : '#ccc';
  upd_res_total();
}
function rd_dow_btns(scope) {
  var dow = [];
  (scope || document).querySelectorAll('[data-dow-btn][data-on="1"]').forEach(function(btn){ dow.push(parseInt(btn.dataset.day)); });
  return dow;
}
// ===== RESERVOIRS =====
function reservoir_total_ml(r) {
  var conc = (r.ingredients||[]).reduce(function(s,x){return s+(x.concentrate_ml||0);},0);
  return conc + (r.water_ml||0) || r.total_ml || 0;
}
function reservoir_remaining(r) {
  var total = reservoir_total_ml(r);
  if (!total || !r.daily_dose_ml || !r.snapshot_date) return null;
  var doses_used = count_dose_days(r.snapshot_date, today_str(), r.dose_dow);
  var ml = Math.max(0, Math.round(((r.snapshot_ml || 0) - doses_used * r.daily_dose_ml) * 10) / 10);
  var pct = Math.round(ml / total * 100);
  var doses_left = r.daily_dose_ml > 0 ? Math.floor(ml / r.daily_dose_ml) : null;
  var days_left = doses_left !== null ? doses_to_cal_days(doses_left, r.dose_dow) : null;
  return {remaining_ml: ml, pct: pct, doses_left: doses_left, days_left: days_left, total_ml: total};
}
// ===== RESERVOIRS =====
var _res_fert_opts = '';
var _res_edit_pending = null;
function add_reservoir(tid, name, ingredients, water_ml, daily_dose_ml, timer_sec, timer_min, snapshot_ml, dose_dow) {
  var d = ld();
  var total = ingredients.reduce(function(s,x){return s+(x.concentrate_ml||0);},0) + (water_ml||0);
  d.reservoirs.push({
    id: gid(), tank_id: tid, name: name,
    ingredients: ingredients, water_ml: water_ml||0,
    daily_dose_ml: daily_dose_ml,
    dose_dow: dose_dow || [],
    timer_sec: timer_sec || 0, timer_min: timer_min || 600,
    snapshot_ml: snapshot_ml != null ? snapshot_ml : total,
    snapshot_date: today_str()
  });
  sv(d); r_life();
}
function del_reservoir(id) {
  var d = ld();
  d.reservoirs = d.reservoirs.filter(function(x){return x.id!==id;});
  sv(d); r_life();
}
function check_reservoir_auto_dose() {
  var d = ld(), tid = at();
  if (!tid) return;
  var now = new Date();
  var cur_min = now.getHours() * 60 + now.getMinutes();
  var today = today_str();
  var changed = false;
  d.reservoirs = (d.reservoirs || []).map(function(r) {
    if (r.tank_id !== tid) return r;
    if (r.timer_min == null) return r;
    if (r.last_auto_dosed_date === today) return r;
    if (cur_min < r.timer_min) return r;
    if (r.dose_dow && r.dose_dow.length && r.dose_dow.indexOf(now.getDay()) === -1) return r;
    if (!Array.isArray(d.maint_log)) d.maint_log = [];
    var dose = r.daily_dose_ml || 0;
    var doses_since = count_dose_days(r.snapshot_date || today, today, r.dose_dow);
    var cur_rem = Math.max(0, Math.round(((r.snapshot_ml || 0) - doses_since * dose) * 10) / 10);
    var new_snapshot = Math.max(0, Math.round((cur_rem - dose) * 10) / 10);
    d.maint_log.push({id:gid(), tank_id:tid, task_id:null,
      task_name:'Auto-dosed: ' + r.name, task_type:'Fertilizer', date:today,
      res_id:r.id, res_dose_ml:dose,
      notes:(dose ? dose + ' ml dispensed by pump' : 'Automated pump dose')});
    changed = true;
    return Object.assign({}, r, {last_auto_dosed_date:today, snapshot_ml: new_snapshot, snapshot_date: today});
  });
  if (changed) sv(d);
}
function do_log_res_dose(id) {
  var d = ld(), r = (d.reservoirs||[]).find(function(x){return x.id===id;}); if (!r) return;
  var rem = reservoir_remaining(r);
  var cur = rem ? rem.remaining_ml : (r.snapshot_ml || 0);
  om('<div class="mtitle">Log Dose &mdash; ' + esc(r.name) + '</div>' +
    '<p style="font-size:13px;color:var(--muted);margin-bottom:12px">Currently ' + cur + ' ml remaining in reservoir.</p>' +
    '<form onsubmit="sub_log_res_dose(event)">' +
    '<input type="hidden" name="res_id" value="' + r.id + '">' +
    '<input type="hidden" name="cur_ml" value="' + cur + '">' +
    fg('Amount dosed (ml)', '<input type="number" name="dose_ml" step="0.1" min="0.1" value="' + (r.daily_dose_ml||'') + '" required style="width:100px">') +
    fg('Notes', '<input type="text" name="notes" placeholder="Optional">') +
    '<div class="mact"><button type="button" class="btn bg" onclick="cm()">Cancel</button><button type="submit" class="btn bp">Log Dose</button></div>' +
    '</form>');
}
function sub_log_res_dose(e) {
  e.preventDefault(); var f = e.target, d = ld();
  var id = f.res_id.value;
  var dose = parseFloat(f.dose_ml.value) || 0;
  var cur = parseFloat(f.cur_ml.value) || 0;
  var today = today_str();
  var r = (d.reservoirs||[]).find(function(x){return x.id===id;}); if (!r) return;
  if (!Array.isArray(d.maint_log)) d.maint_log = [];
  d.maint_log.push({id:gid(), tank_id:r.tank_id, task_id:null,
    task_name:'Dosed: ' + r.name, task_type:'Fertilizer', date:today,
    res_id:id, res_dose_ml:dose,
    notes:dose + ' ml' + (f.notes.value.trim() ? ' — ' + f.notes.value.trim() : '')});
  var new_remaining = Math.max(0, Math.round((cur - dose) * 10) / 10);
  d.reservoirs = d.reservoirs.map(function(x){
    return x.id===id ? Object.assign({},x,{snapshot_ml:new_remaining,snapshot_date:today}) : x;
  });
  sv(d); cm(); r_maint();
}
function add_res_ingredient(fert_id, ml, is_existing) {
  var wrap = document.getElementById('res_ingredients');
  if (!wrap) return;
  var row = document.createElement('div');
  row.className = 'res_ing_row';
  if (is_existing) row.setAttribute('data-existing', '1');
  row.style.cssText = 'display:flex;gap:6px;align-items:center;margin-bottom:4px;flex-wrap:wrap';
  row.innerHTML = '<select name="res_ing_fert" style="flex:1;min-width:120px">' + _res_fert_opts + '</select>' +
    '<input type="number" name="res_ing_ml" step="0.1" min="0" placeholder="ml" style="width:80px" oninput="upd_res_total()"> ml conc' +
    ' <button type="button" class="btn bd bs" style="padding:1px 7px" onclick="this.parentNode.remove();upd_res_total()">&#x2715;</button>';
  wrap.appendChild(row);
  if (fert_id) row.querySelector('select').value = fert_id;
  if (ml != null) row.querySelector('input[name="res_ing_ml"]').value = ml;
  upd_res_total();
}
function upd_res_total() {
  var wrap = document.getElementById('res_ingredients');
  var water_inp = document.querySelector('[name="res_water_ml"]');
  var daily_inp = document.querySelector('[name="res_daily_ml"]');
  var lbl = document.getElementById('res_total_lbl');
  if (!lbl) return;
  var total = 0;
  if (wrap) wrap.querySelectorAll('[name="res_ing_ml"]').forEach(function(inp){ total += parseFloat(inp.value)||0; });
  total += parseFloat(water_inp && water_inp.value) || 0;
  var daily = parseFloat(daily_inp && daily_inp.value) || 0;
  var doses = daily > 0 ? Math.floor(total / daily) : null;
  var dow = rd_dow_btns();
  var suffix = '';
  if (doses !== null) {
    suffix = ' — ' + doses + ' doses';
    var cal = doses_to_cal_days(doses, dow);
    if (cal !== doses) suffix += ' (~' + cal + ' days)';
    else suffix += ' (' + doses + ' days)';
  }
  lbl.textContent = total > 0 ? '= ' + Math.round(total*10)/10 + ' ml total' + suffix : '';
}
function do_add_reservoir() {
  var d = ld(), tid = at();
  var tank_ferts = d.ferts.filter(function(f){return f.tank_id===tid && f.automated;});
  _res_fert_opts = '<option value="">Select fertilizer</option>' +
    tank_ferts.map(function(f){ return '<option value="' + f.id + '">' + esc(f.name) + '</option>'; }).join('');
  var h = '<div class="card"><div class="ctitle">Add Dosing Reservoir</div>' +
    '<form id="res_frm" onsubmit="event.preventDefault();sub_reservoir()">' +
    fg('Name', '<input type="text" name="res_name" placeholder="e.g. Macro Blend" required style="width:200px">') +
    '<div class="fg"><label>Ingredients</label>' +
    '<div id="res_ingredients" style="margin-bottom:6px"></div>' +
    '<button type="button" class="btn bg bs" style="font-size:12px" onclick="add_res_ingredient()">+ Add fertilizer</button></div>' +
    '<div class="fg"><label>Water (dilution)</label>' +
    '<div style="display:flex;gap:8px;align-items:center">' +
    '<input type="number" name="res_water_ml" step="0.1" min="0" placeholder="0" style="width:80px" oninput="upd_res_total()"> ml' +
    ' <span id="res_total_lbl" style="color:var(--muted);font-style:italic"></span></div></div>' +
    '<div class="fg"><label>Daily dose</label>' +
    '<div style="display:flex;gap:8px;align-items:center">' +
    '<input type="number" name="res_daily_ml" step="0.1" min="0.1" placeholder="5" required style="width:70px" oninput="upd_res_total()"> ml/day from reservoir</div></div>' +
    '<div class="fg"><label>Timer</label><div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">' +
    '<input type="number" name="res_timer_sec" step="1" min="1" placeholder="30" style="width:70px"> seconds at' +
    ' <select name="res_timer_min">' + mk_time_opts(600) + '</select></div></div>' +
    '<div class="fg"><label>Dose days</label>' + mk_dow_btns([]) +
    '<div style="font-size:12px;color:var(--muted);margin-top:6px">Leave all unselected to dose daily</div></div>' +
    '<div style="text-align:right;margin-top:12px"><button type="button" class="btn bg bs" onclick="cm()">Cancel</button> <button type="submit" class="btn bp bs">Save</button></div>' +
    '</form></div>';
  om(h);
}
function sub_reservoir() {
  var f = document.getElementById('res_frm');
  var name = f.res_name.value.trim(); if (!name) return;
  var rows = document.querySelectorAll('#res_frm .res_ing_row');
  var seen = {}, ingredients = [];
  rows.forEach(function(row){
    var fid = row.querySelector('[name="res_ing_fert"]').value;
    var ml = parseFloat(row.querySelector('[name="res_ing_ml"]').value) || 0;
    if (fid && ml > 0) {
      if (seen[fid]) { seen[fid].concentrate_ml = Math.round((seen[fid].concentrate_ml + ml) * 10) / 10; }
      else { seen[fid] = {fert_id: fid, concentrate_ml: ml}; ingredients.push(seen[fid]); }
    }
  });
  var water_ml = parseFloat(f.res_water_ml.value) || 0;
  var daily_ml = parseFloat(f.res_daily_ml.value) || 0;
  var timer_sec = parseInt(f.res_timer_sec.value) || 0;
  var timer_min = parseInt(f.res_timer_min.value) || 600;
  var dose_dow = rd_dow_btns(f);
  add_reservoir(at(), name, ingredients, water_ml, daily_ml, timer_sec, timer_min, null, dose_dow);
  cm();
}
function do_edit_reservoir(id) {
  var d = ld(), r = d.reservoirs.find(function(x){return x.id===id;}); if (!r) return;
  var tid = r.tank_id;
  var tank_ferts = d.ferts.filter(function(f){return f.tank_id===tid;});
  _res_fert_opts = '<option value="">Select fertilizer</option>' +
    tank_ferts.map(function(f){ return '<option value="' + f.id + '">' + esc(f.name) + (f.automated ? '' : ' (manual)') + '</option>'; }).join('');
  var rem = reservoir_remaining(r);
  var cur_ml = rem ? rem.remaining_ml : (r.snapshot_ml || 0);
  var total = reservoir_total_ml(r);

  // Build per-ingredient breakdown: recipe | remaining now | per dose
  var hdr = '<div style="display:grid;grid-template-columns:1fr 70px 70px 70px;gap:4px;font-size:11px;font-weight:700;color:var(--muted);text-transform:uppercase;letter-spacing:.4px;padding:0 8px 4px">' +
    '<span>Ingredient</span><span style="text-align:right">Recipe</span><span style="text-align:right">In tank</span><span style="text-align:right">Per dose</span></div>';
  var existing_rows = (r.ingredients||[]).map(function(ing){
    var f = d.ferts.find(function(x){ return x.id === ing.fert_id; });
    var in_tank = total > 0 ? Math.round(cur_ml * ing.concentrate_ml / total * 10) / 10 : '—';
    var per_dose = total > 0 ? Math.round((r.daily_dose_ml||0) * ing.concentrate_ml / total * 10) / 10 : '—';
    return '<div style="display:grid;grid-template-columns:1fr 70px 70px 70px;gap:4px;align-items:center;padding:4px 8px;background:var(--bg2);border-radius:4px;margin-bottom:3px;font-size:13px">' +
      '<span style="font-weight:600">' + esc(f ? f.name : 'Unknown') + '</span>' +
      '<span style="text-align:right;color:var(--muted)">' + ing.concentrate_ml + ' ml</span>' +
      '<span style="text-align:right;color:#3a7bd5;font-weight:600">' + in_tank + ' ml</span>' +
      '<span style="text-align:right;color:#2a9d58;font-weight:600">' + per_dose + ' ml</span></div>';
  }).join('');
  if (r.water_ml) {
    var w_in_tank = total > 0 ? Math.round(cur_ml * r.water_ml / total * 10) / 10 : '—';
    var w_per_dose = total > 0 ? Math.round((r.daily_dose_ml||0) * r.water_ml / total * 10) / 10 : '—';
    existing_rows += '<div style="display:grid;grid-template-columns:1fr 70px 70px 70px;gap:4px;align-items:center;padding:4px 8px;background:var(--bg2);border-radius:4px;margin-bottom:3px;font-size:13px">' +
      '<span style="color:var(--muted)">Water (dilution)</span>' +
      '<span style="text-align:right;color:var(--muted)">' + r.water_ml + ' ml</span>' +
      '<span style="text-align:right;color:#3a7bd5;font-weight:600">' + w_in_tank + ' ml</span>' +
      '<span style="text-align:right;color:#2a9d58;font-weight:600">' + w_per_dose + ' ml</span></div>';
  }
  var total_row = '<div style="display:grid;grid-template-columns:1fr 70px 70px 70px;gap:4px;padding:4px 8px;border-top:1px solid #dde;margin-top:2px;font-size:12px;font-weight:700">' +
    '<span style="color:var(--muted)">Total</span>' +
    '<span style="text-align:right">' + total + ' ml</span>' +
    '<span style="text-align:right;color:#3a7bd5">' + cur_ml + ' ml</span>' +
    '<span style="text-align:right;color:#2a9d58">' + (r.daily_dose_ml||'—') + ' ml</span></div>';

  var h = '<div class="card"><div class="ctitle">Edit Reservoir</div>' +
    '<form id="res_edit_frm" onsubmit="event.preventDefault();sub_edit_reservoir()" data-id="' + r.id + '">' +
    fg('Name', '<input type="text" name="res_name" value="' + esc(r.name) + '" required style="width:200px">') +
    '<div class="fg"><label>Current contents</label>' + hdr + existing_rows + total_row + '</div>' +
    '<div class="fg"><label>Add fertilizer</label>' +
    '<div id="res_ingredients" style="margin-bottom:6px"></div>' +
    '<button type="button" class="btn bg bs" style="font-size:12px" onclick="add_res_ingredient()">+ Add fertilizer</button>' +
    '<div style="font-size:12px;color:var(--muted);margin-top:4px">New amounts are added to the existing recipe and current volume.</div></div>' +
    '<div class="fg"><label>Add water (ml)</label>' +
    '<div style="display:flex;gap:8px;align-items:center">' +
    '<input type="number" name="res_water_ml" step="0.1" min="0" placeholder="0" style="width:80px" oninput="upd_res_total()"> ml' +
    '<div style="font-size:12px;color:var(--muted)">Adds to current volume and updates dilution ratio.</div></div></div>' +
    '<div class="fg"><label>Dose per application</label>' +
    '<div style="display:flex;gap:8px;align-items:center">' +
    '<input type="number" name="res_daily_ml" step="0.1" min="0.1" value="' + (r.daily_dose_ml||'') + '" required style="width:70px" oninput="upd_res_total()"> ml/dose' +
    ' <span id="res_total_lbl" style="color:var(--muted);font-style:italic"></span></div></div>' +
    '<div class="fg"><label>Timer</label><div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">' +
    '<input type="number" name="res_timer_sec" step="1" min="1" value="' + (r.timer_sec||'') + '" placeholder="30" style="width:70px"> seconds at' +
    ' <select name="res_timer_min">' + mk_time_opts(r.timer_min||600) + '</select></div></div>' +
    '<div class="fg"><label>Dose days</label>' + mk_dow_btns(r.dose_dow) +
    '<div style="font-size:12px;color:var(--muted);margin-top:6px">Leave all unselected to dose daily</div></div>' +
    '<div style="text-align:right;margin-top:12px"><button type="button" class="btn bg bs" onclick="cm()">Cancel</button> <button type="submit" class="btn bp bs">Review &amp; Save</button></div>' +
    '</form></div>';
  om(h);
}
function sub_edit_reservoir() {
  var f = document.getElementById('res_edit_frm');
  var id = f.dataset.id;
  var d = ld();
  var r_orig = d.reservoirs.find(function(x){return x.id===id;}); if (!r_orig) return;
  var name = f.res_name.value.trim(); if (!name) return;
  // Start from existing ingredients unchanged — only new rows are appended
  var ingredients = (r_orig.ingredients || []).map(function(ing){ return Object.assign({}, ing); });
  var seen = {}; ingredients.forEach(function(ing){ seen[ing.fert_id] = ing; });
  var new_ml = 0;
  document.querySelectorAll('#res_edit_frm .res_ing_row').forEach(function(row){
    var fid = row.querySelector('[name="res_ing_fert"]').value;
    var ml = parseFloat(row.querySelector('[name="res_ing_ml"]').value) || 0;
    if (fid && ml > 0) {
      new_ml += ml;
      if (seen[fid]) { seen[fid].concentrate_ml = Math.round((seen[fid].concentrate_ml + ml) * 10) / 10; }
      else { seen[fid] = {fert_id: fid, concentrate_ml: ml}; ingredients.push(seen[fid]); }
    }
  });
  var new_water = parseFloat(f.res_water_ml ? f.res_water_ml.value : '0') || 0;
  var daily_ml = parseFloat(f.res_daily_ml.value) || 0;
  var timer_sec = parseInt(f.res_timer_sec.value) || 0;
  var timer_min = parseInt(f.res_timer_min.value) || 600;
  var dose_dow = rd_dow_btns(f);
  var rem = reservoir_remaining(r_orig);
  var cur_remaining = rem ? rem.remaining_ml : (r_orig.snapshot_ml || 0);
  var snapshot_ml = cur_remaining + new_ml + new_water;
  var new_water_ml = (r_orig.water_ml||0) + new_water;
  // Compute new total for per-ingredient breakdown in confirmation
  var new_total = ingredients.reduce(function(s,x){return s+(x.concentrate_ml||0);},0) + new_water_ml;
  // Build confirmation breakdown
  var ferts_map = {};
  (d.ferts||[]).forEach(function(x){ ferts_map[x.id] = x.name; });
  var hdr = '<div style="display:grid;grid-template-columns:1fr 75px 75px;gap:4px;font-size:11px;font-weight:700;color:var(--muted);text-transform:uppercase;letter-spacing:.4px;padding:0 8px 4px">' +
    '<span>Ingredient</span><span style="text-align:right">In reservoir</span><span style="text-align:right">Per dose</span></div>';
  var rows = ingredients.map(function(ing){
    var nm = esc(ferts_map[ing.fert_id] || 'Unknown');
    var in_res = new_total > 0 ? Math.round(snapshot_ml * ing.concentrate_ml / new_total * 10) / 10 : '—';
    var per_dose = new_total > 0 ? Math.round(daily_ml * ing.concentrate_ml / new_total * 10) / 10 : '—';
    return '<div style="display:grid;grid-template-columns:1fr 75px 75px;gap:4px;align-items:center;padding:4px 8px;background:var(--bg2);border-radius:4px;margin-bottom:3px;font-size:13px">' +
      '<span style="font-weight:600">' + nm + '</span>' +
      '<span style="text-align:right;color:#3a7bd5;font-weight:600">' + in_res + ' ml</span>' +
      '<span style="text-align:right;color:#2a9d58;font-weight:600">' + per_dose + ' ml</span></div>';
  }).join('');
  if (new_water_ml > 0) {
    var w_in_res = new_total > 0 ? Math.round(snapshot_ml * new_water_ml / new_total * 10) / 10 : '—';
    var w_per_dose = new_total > 0 ? Math.round(daily_ml * new_water_ml / new_total * 10) / 10 : '—';
    rows += '<div style="display:grid;grid-template-columns:1fr 75px 75px;gap:4px;align-items:center;padding:4px 8px;background:var(--bg2);border-radius:4px;margin-bottom:3px;font-size:13px">' +
      '<span style="color:var(--muted)">Water (dilution)</span>' +
      '<span style="text-align:right;color:#3a7bd5;font-weight:600">' + w_in_res + ' ml</span>' +
      '<span style="text-align:right;color:#2a9d58;font-weight:600">' + w_per_dose + ' ml</span></div>';
  }
  var total_row = '<div style="display:grid;grid-template-columns:1fr 75px 75px;gap:4px;padding:5px 8px;border-top:1px solid #dde;margin-top:2px;font-size:12px;font-weight:700">' +
    '<span style="color:var(--muted)">Total</span>' +
    '<span style="text-align:right;color:#3a7bd5">' + Math.round(snapshot_ml * 10) / 10 + ' ml</span>' +
    '<span style="text-align:right;color:#2a9d58">' + daily_ml + ' ml</span></div>';
  var names_text = ['Sun','Mon','Tue','Wed','Thu','Fri','Sat'];
  var sched_text = dose_dow.length ? dose_dow.map(function(i){ return names_text[i]; }).join('/') : 'daily';
  // Store the pending update
  d.reservoirs = d.reservoirs.map(function(r) {
    if (r.id !== id) return r;
    return Object.assign({}, r, {name: name, ingredients: ingredients,
      water_ml: new_water_ml,
      daily_dose_ml: daily_ml, timer_sec: timer_sec, timer_min: timer_min,
      dose_dow: dose_dow, snapshot_ml: snapshot_ml, snapshot_date: today_str()});
  });
  _res_edit_pending = d;
  // Show confirmation
  om('<div class="card"><div class="ctitle">Confirm Save — ' + esc(name) + '</div>' +
    '<p style="font-size:12px;color:var(--muted);margin-bottom:10px">Doses <strong>' + daily_ml + ' ml</strong> ' + sched_text + '. After saving:</p>' +
    hdr + rows + total_row +
    '<div class="mact"><button class="btn bg" onclick="cm()">Cancel</button>' +
    '<button class="btn bp" onclick="confirm_res_edit()">Save</button></div></div>');
}
function confirm_res_edit() {
  if (!_res_edit_pending) return;
  sv(_res_edit_pending);
  _res_edit_pending = null;
  cm(); r_life();
}
function do_topup_reservoir(id) {
  var d = ld(), r = d.reservoirs.find(function(x){return x.id===id;}); if (!r) return;
  var rem = reservoir_remaining(r);
  var cur = rem ? rem.remaining_ml : (r.snapshot_ml || 0);
  var total = reservoir_total_ml(r);
  var ferts_map = {};
  (d.ferts||[]).forEach(function(f){ ferts_map[f.id] = f.name; });
  // Compute GCD of all amounts to show simplified ratio
  var all_amounts = (r.ingredients||[]).map(function(ing){ return ing.concentrate_ml; });
  if (r.water_ml) all_amounts.push(r.water_ml);
  function gcd(a, b) { a = Math.round(a * 10); b = Math.round(b * 10); while (b) { var t = b; b = a % b; a = t; } return a / 10; }
  var g = all_amounts.reduce(gcd) || 1;
  // Build recipe ratio rows
  var recipe_rows = (r.ingredients||[]).map(function(ing){
    var nm = ferts_map[ing.fert_id] || '?';
    var parts = Math.round(ing.concentrate_ml / g * 10) / 10;
    return '<div style="display:flex;justify-content:space-between;font-size:13px;padding:3px 0">' +
           '<span>' + esc(nm) + '</span>' +
           '<span style="font-weight:600">' + parts + ' part' + (parts === 1 ? '' : 's') + '</span></div>';
  }).join('');
  if (r.water_ml) {
    var water_parts = Math.round(r.water_ml / g * 10) / 10;
    recipe_rows += '<div style="display:flex;justify-content:space-between;font-size:13px;padding:3px 0;color:var(--muted)">' +
                   '<span>Water (dilution)</span>' +
                   '<span style="font-weight:600">' + water_parts + ' part' + (water_parts === 1 ? '' : 's') + '</span></div>';
  }
  var h = '<div class="card"><div class="ctitle">Top Up — ' + esc(r.name) + '</div>' +
    '<p style="font-size:13px;color:var(--muted);margin-bottom:10px">Currently <strong>' + cur + ' ml</strong> remaining.</p>' +
    '<div style="background:#f5f8fb;border-radius:6px;padding:10px 12px;margin-bottom:14px">' +
    '<div style="font-size:11px;font-weight:700;color:var(--muted);text-transform:uppercase;letter-spacing:.5px;margin-bottom:6px">Recipe (mix to this ratio)</div>' +
    recipe_rows +
    '</div>' +
    '<form onsubmit="event.preventDefault();sub_topup_reservoir()" id="res_topup_frm" data-id="' + id + '" data-cur="' + cur + '">' +
    '<div class="fg"><label>How much are you adding?</label>' +
    '<div style="display:flex;gap:8px;align-items:center">' +
    '<input type="number" name="topup_ml" step="0.1" min="0.1" placeholder="' + total + '" style="width:90px" oninput="upd_topup_preview()"> ml' +
    ' <span id="topup_after" style="color:var(--ok);font-size:12px;font-weight:600"></span></div></div>' +
    '<div style="text-align:right;margin-top:10px"><button type="button" class="btn bg bs" onclick="cm()">Cancel</button> ' +
    '<button type="submit" class="btn bp bs">Top Up</button></div>' +
    '</form></div>';
  om(h);
}
function upd_topup_preview() {
  var frm = document.getElementById('res_topup_frm');
  var lbl = document.getElementById('topup_after');
  if (!frm || !lbl) return;
  var v = parseFloat(frm.topup_ml.value) || 0;
  var cur = parseFloat(frm.dataset.cur) || 0;
  lbl.textContent = v > 0 ? ('→ ' + Math.round((cur + v) * 10) / 10 + ' ml after top-up') : '';
}
function sub_topup_reservoir() {
  var frm = document.getElementById('res_topup_frm');
  var id = frm.dataset.id;
  var cur = parseFloat(frm.dataset.cur) || 0;
  var added = parseFloat(frm.topup_ml.value) || 0;
  if (!added) return;
  var d = ld();
  d.reservoirs = d.reservoirs.map(function(r){
    return r.id !== id ? r : Object.assign({}, r, {
      snapshot_ml: Math.round((cur + added) * 10) / 10,
      snapshot_date: today_str()
    });
  });
  sv(d); cm(); r_life(); r_maint();
}
// ===== RESERVOIR CALCULATOR =====
var _calc_fert_opts = '';

function do_reservoir_calc(id) {
  var d = ld(), tid = at();
  var tank_ferts = d.ferts.filter(function(f){ return f.tank_id === tid; });
  _calc_fert_opts = '<option value="">-- select --</option>' +
    tank_ferts.map(function(f){ return '<option value="' + f.id + '">' + esc(f.name) + '</option>'; }).join('');

  var res_opts = (d.reservoirs || []).filter(function(r){ return r.tank_id === tid; })
    .map(function(r){
      return '<option value="' + r.id + '"' + (r.id === id ? ' selected' : '') + '>' + esc(r.name) + '</option>';
    }).join('');

  var mode_add = !!id;
  var h = '<div class="card"><div class="ctitle">Reservoir Calculator</div>' +
    '<div style="display:flex;gap:16px;margin-bottom:14px">' +
    '<label style="display:flex;align-items:center;gap:6px;cursor:pointer">' +
    '<input type="radio" name="calc_mode" value="add" onchange="upd_calc_mode()"' + (mode_add ? ' checked' : '') + '> Add to existing</label>' +
    '<label style="display:flex;align-items:center;gap:6px;cursor:pointer">' +
    '<input type="radio" name="calc_mode" value="new" onchange="upd_calc_mode()"' + (!mode_add ? ' checked' : '') + '> New recipe</label>' +
    '</div>' +

    // --- Add to existing ---
    '<div id="calc_add_sec" style="' + (!mode_add ? 'display:none' : '') + '">' +
    '<div class="fg"><label>Reservoir</label>' +
    '<select id="calc_res_sel" onchange="upd_calc_res_info()">' + res_opts + '</select></div>' +
    '<div id="calc_res_info" style="font-size:12px;color:var(--muted);margin:-8px 0 10px;line-height:1.6"></div>' +
    '<div class="fg"><label>New fertilizer</label>' +
    '<select id="calc_new_fert">' + _calc_fert_opts + '</select></div>' +
    '<div class="fg"><label>Desired dose of new fertilizer</label>' +
    '<div style="display:flex;align-items:center;gap:8px">' +
    '<input type="number" id="calc_new_dose" step="0.1" min="0.01" placeholder="0.5" style="width:80px"> ml/dose' +
    '</div></div>' +
    '<div style="margin-bottom:12px"><button type="button" class="btn bp bs" onclick="calc_res_add()">Calculate</button></div>' +
    '<div id="calc_add_result"></div>' +
    '</div>' +

    // --- New recipe ---
    '<div id="calc_new_sec" style="' + (mode_add ? 'display:none' : '') + '">' +
    '<div class="fg"><label>Ingredients</label>' +
    '<div id="calc_new_rows" style="margin-bottom:8px"></div>' +
    '<button type="button" class="btn bg bs" style="font-size:12px" onclick="add_calc_row()">+ Add ingredient</button></div>' +
    '<div class="fg"><label>Water</label>' +
    '<div style="display:flex;align-items:center;gap:8px">' +
    '<input type="number" id="calc_water_parts" step="0.1" min="0" value="2" style="width:70px"> parts</div></div>' +
    '<div class="fg"><label>Target total volume</label>' +
    '<div style="display:flex;align-items:center;gap:8px">' +
    '<input type="number" id="calc_target_ml" step="1" min="1" placeholder="90" style="width:80px"> ml</div></div>' +
    '<div style="margin-bottom:12px"><button type="button" class="btn bp bs" onclick="calc_res_new()">Calculate</button></div>' +
    '<div id="calc_new_result"></div>' +
    '</div>' +

    '<div style="text-align:right;margin-top:12px"><button type="button" class="btn bg bs" onclick="cm()">Close</button></div>' +
    '</div>';
  om(h);

  if (!mode_add) {
    add_calc_row();
  } else {
    upd_calc_res_info();
  }
}

function upd_calc_mode() {
  var mode = document.querySelector('[name="calc_mode"]:checked');
  if (!mode) return;
  var is_add = mode.value === 'add';
  document.getElementById('calc_add_sec').style.display = is_add ? '' : 'none';
  document.getElementById('calc_new_sec').style.display = is_add ? 'none' : '';
}

function upd_calc_res_info() {
  var sel = document.getElementById('calc_res_sel');
  var el = document.getElementById('calc_res_info');
  if (!sel || !el) return;
  var id = sel.value;
  if (!id) { el.innerHTML = ''; return; }
  var d = ld();
  var r = d.reservoirs.find(function(x){ return x.id === id; });
  if (!r) return;
  var total = reservoir_total_ml(r);
  var rem = reservoir_remaining(r);
  var remaining_ml = rem ? rem.remaining_ml : (r.snapshot_ml || total);
  var doses = r.daily_dose_ml > 0 ? Math.floor(total / r.daily_dose_ml) : '—';
  var sched = r.dose_dow && r.dose_dow.length ? ['Sun','Mon','Tue','Wed','Thu','Fri','Sat'].filter(function(_,i){ return r.dose_dow.indexOf(i)!==-1; }).join('/') : 'daily';
  var rows = (r.ingredients || []).map(function(ing){
    var f = d.ferts.find(function(x){ return x.id === ing.fert_id; });
    return '<div style="color:#3a7bd5">' + esc(f ? f.name : 'Unknown') + ': <strong>' + ing.concentrate_ml + ' ml</strong></div>';
  });
  if (r.water_ml) rows.push('<div style="color:#3a7bd5">Water: <strong>' + r.water_ml + ' ml</strong></div>');
  el.innerHTML = '<div style="background:var(--bg2);border-radius:6px;padding:10px;margin-bottom:4px;font-size:13px">' +
    rows.join('') +
    '<div style="border-top:1px solid #dde;margin-top:6px;padding-top:6px;color:var(--muted)">Total: ' + total + ' ml &nbsp;|&nbsp; ' + (r.daily_dose_ml || '?') + ' ml &nbsp;|&nbsp; ' + sched + ' &nbsp;|&nbsp; ' + doses + ' doses &nbsp;|&nbsp; ' + remaining_ml + ' ml remaining</div>' +
    '</div>';
}

function add_calc_row() {
  var row = document.createElement('div');
  row.className = 'calc_ing_row';
  row.style.cssText = 'display:flex;gap:8px;align-items:center;margin-bottom:6px';
  row.innerHTML = '<select style="flex:1">' + _calc_fert_opts + '</select>' +
    '<input type="number" value="1" min="0.01" step="0.1" style="width:60px"> parts' +
    '<button type="button" class="btn bd bs" style="font-size:11px;padding:3px 7px" onclick="this.parentNode.remove()">&#x2715;</button>';
  document.getElementById('calc_new_rows').appendChild(row);
}

function calc_res_add() {
  var d = ld();
  var res_id = document.getElementById('calc_res_sel').value;
  var fert_id = document.getElementById('calc_new_fert').value;
  var new_dose = parseFloat(document.getElementById('calc_new_dose').value) || 0;
  var out = document.getElementById('calc_add_result');
  if (!out) return;

  if (!res_id || !fert_id || new_dose <= 0) {
    out.innerHTML = '<p style="color:var(--red);font-size:13px">Fill in all fields.</p>';
    return;
  }
  var r = d.reservoirs.find(function(x){ return x.id === res_id; });
  var fert = d.ferts.find(function(x){ return x.id === fert_id; });
  if (!r || !fert) return;

  var old_dose = r.daily_dose_ml || 0;
  if (!old_dose) {
    out.innerHTML = '<p style="color:var(--red);font-size:13px">Reservoir has no daily dose set.</p>';
    return;
  }

  var rem = reservoir_remaining(r);
  var remaining_ml = rem ? rem.remaining_ml : (r.snapshot_ml || reservoir_total_ml(r));
  var full_total = reservoir_total_ml(r);

  var doses_left = remaining_ml / old_dose;
  var add_now = Math.round(new_dose * doses_left * 10) / 10;
  var new_total_now = Math.round((remaining_ml + add_now) * 10) / 10;
  var new_daily = Math.round((old_dose + new_dose) * 10) / 10;

  // Build future ratio from actual recipe volumes
  var full_days = old_dose > 0 ? full_total / old_dose : 0;
  var new_fert_in_full = Math.round(new_dose * full_days * 10) / 10;

  var ratio_items = [];
  (r.ingredients || []).forEach(function(ing) {
    var f = d.ferts.find(function(x){ return x.id === ing.fert_id; });
    if (ing.concentrate_ml > 0) ratio_items.push({label: f ? f.name : 'Fert', val: ing.concentrate_ml, is_new: false});
  });
  if (r.water_ml > 0) ratio_items.push({label: 'Water', val: r.water_ml, is_new: false});
  ratio_items.push({label: fert.name, val: new_fert_in_full, is_new: true});

  function igcd(a, b) { while (b) { var t = b; b = a % b; a = t; } return a; }
  var scaled = ratio_items.map(function(x){ return Math.round(x.val * 10); });
  var g = scaled.reduce(igcd) || 1;
  var simp = scaled.map(function(x){ return x / g; });

  var ratio_html = ratio_items.map(function(x, i){
    var color = x.is_new ? '#e05252' : '#3a7bd5';
    return '<span style="color:' + color + '">' + esc(x.label) + '</span>';
  }).join(' : ') + ' = ' + simp.map(function(v, i){
    var color = ratio_items[i].is_new ? '#e05252' : '#3a7bd5';
    return '<span style="color:' + color + '"><strong>' + v + '</strong></span>';
  }).join(' : ');

  out.innerHTML = '<div style="background:var(--bg2);border-radius:6px;padding:12px;font-size:13px;line-height:1.9">' +
    'Add <strong>' + add_now + ' ml</strong> of ' + esc(fert.name) + ' to the reservoir<br>' +
    '<span style="color:var(--muted)">' + remaining_ml + ' ml &divide; ' + old_dose + ' ml/dose = ' + Math.round(doses_left) + ' doses &times; ' + new_dose + ' ml/dose</span><br>' +
    'New volume: <strong>' + new_total_now + ' ml</strong><br>' +
    'Update daily dose to: <strong>' + new_daily + ' ml/day</strong><br><br>' +
    'Future recipe ratio: ' + ratio_html +
    '</div>';
}

function calc_res_new() {
  var water_parts = parseFloat(document.getElementById('calc_water_parts').value) || 0;
  var target_ml = parseFloat(document.getElementById('calc_target_ml').value) || 0;
  var out = document.getElementById('calc_new_result');
  if (!out) return;

  if (target_ml <= 0) {
    out.innerHTML = '<p style="color:var(--red);font-size:13px">Enter a target volume.</p>';
    return;
  }
  var d = ld();
  var rows = document.querySelectorAll('#calc_new_rows .calc_ing_row');
  var ingredients = [];
  rows.forEach(function(row){
    var sel = row.querySelector('select');
    var inp = row.querySelector('input');
    var fid = sel ? sel.value : '';
    var parts = inp ? (parseFloat(inp.value) || 0) : 0;
    if (fid && parts > 0) {
      var f = d.ferts.find(function(x){ return x.id === fid; });
      ingredients.push({name: f ? f.name : 'Unknown', parts: parts});
    }
  });

  if (!ingredients.length) {
    out.innerHTML = '<p style="color:var(--red);font-size:13px">Add at least one ingredient.</p>';
    return;
  }
  var total_parts = ingredients.reduce(function(s, x){ return s + x.parts; }, 0) + water_parts;
  var rows_html = ingredients.map(function(ing){
    var ml = Math.round(target_ml * (ing.parts / total_parts) * 10) / 10;
    return '<tr><td style="padding:4px 8px 4px 0">' + esc(ing.name) + '</td>' +
      '<td style="padding:4px 8px;color:var(--muted)">' + ing.parts + ' parts</td>' +
      '<td style="padding:4px 0;font-weight:600">' + ml + ' ml</td></tr>';
  });
  if (water_parts > 0) {
    var water_ml = Math.round(target_ml * (water_parts / total_parts) * 10) / 10;
    rows_html.push('<tr><td style="padding:4px 8px 4px 0">Water</td>' +
      '<td style="padding:4px 8px;color:var(--muted)">' + water_parts + ' parts</td>' +
      '<td style="padding:4px 0;font-weight:600">' + water_ml + ' ml</td></tr>');
  }
  out.innerHTML = '<div style="background:var(--bg2);border-radius:6px;padding:12px;font-size:13px">' +
    '<strong>Recipe for ' + target_ml + ' ml</strong>' +
    '<table style="width:100%;margin-top:8px;border-collapse:collapse">' +
    rows_html.join('') +
    '</table></div>';
}

function fmt_schedule(t) {
  if (t.dow && t.dow.length) {
    return ['Sun','Mon','Tue','Wed','Thu','Fri','Sat'].filter(function(_,i){ return t.dow.indexOf(i) !== -1; }).join(', ');
  }
  return 'Every ' + (t.freq || t.freq_days || 7) + ' days';
}
function days_til(due) {
  var now = new Date(); now.setHours(0,0,0,0);
  return Math.ceil((new Date(due + 'T00:00:00') - now) / 86400000);
}
function ucls(days) { return days < 0 ? 'tover' : days <= 3 ? 'tsoon' : 'tok'; }
function add_task(tid, type, name, freq, last, notes, notify, notify_min, dow) {
  var d = ld();
  var nd = dow && dow.length ? next_due_dow(last, dow) : next_due(last, freq);
  var new_id = gid();
  d.tasks.push({id:new_id, tank_id:tid, type:type, name:name, freq:dow?null:parseInt(freq)||7, dow:dow||null, last_done:last, next_due:nd, notes:notes||'', notify:notify||'on_day', notify_min:notify_min!=null?parseInt(notify_min):480});
  sv(d);
  return new_id;
}
function del_task(id) {
  var d = ld(), item = d.tasks.find(function(x){return x.id===id;});
  if (!confirm('Delete "' + (item ? item.name : 'this task') + '"? Cannot be undone.')) return;
  d.tasks = d.tasks.filter(function(x){return x.id!==id;});
  d.ferts = (d.ferts||[]).map(function(f){ return f.task_id === id ? Object.assign({}, f, {task_id:null}) : f; });
  sv(d);
}
function mark_done_prompt(id) {
  var d = ld();
  var task = d.tasks.find(function(t){ return t.id === id; }); if (!task) return;
  var vol_unit = get_pref().vol === 'L' ? 'L' : 'gal';
  var extra = '';
  if (task.type === 'Water Change') {
    extra = '<div class="fg"><label style="font-size:12px;font-weight:600;display:block;margin-bottom:4px">Volume changed (' + vol_unit + ') <span style="font-weight:400;color:var(--muted)">(optional)</span></label>' +
      '<input type="number" id="mlog_vol" min="0" step="0.1" placeholder="e.g. 15" style="width:100%;box-sizing:border-box"></div>';
  } else if (task.type === 'Fertilizer') {
    extra = '<div class="fg"><label style="font-size:12px;font-weight:600;display:block;margin-bottom:4px">Dose <span style="font-weight:400;color:var(--muted)">(optional)</span></label>' +
      '<input type="text" id="mlog_detail" placeholder="e.g. 5 ml" style="width:100%;box-sizing:border-box"></div>';
  }
  om('<div class="mtitle">&#x2705; Mark Done</div>' +
    '<div style="font-size:14px;font-weight:600;margin-bottom:8px">' + esc(task.name) + '</div>' +
    '<div class="fg"><label style="font-size:12px;font-weight:600;display:block;margin-bottom:4px">Date</label>' +
    '<input type="date" id="mlog_date" value="' + today_str() + '" style="width:100%;box-sizing:border-box"></div>' +
    extra +
    '<div class="fg"><label style="font-size:12px;font-weight:600;display:block;margin-bottom:4px">Note <span style="font-weight:400;color:var(--muted)">(optional)</span></label>' +
    '<input type="text" id="mlog_note" placeholder="e.g. dosed Prime, used RO mix" style="width:100%;box-sizing:border-box"></div>' +
    '<div class="fg"><label style="font-size:12px;font-weight:600;display:block;margin-bottom:4px">Cost (' + (get_pref().currency || '₹') + ') <span style="font-weight:400;color:var(--muted)">(optional)</span></label>' +
    '<input type="number" id="mlog_cost" min="0" step="0.01" placeholder="0.00" style="width:100%;box-sizing:border-box"></div>' +
    '<div class="mact"><button class="btn bg" onclick="cm()">Cancel</button>' +
    '<button class="btn bg" style="color:var(--warn);border-color:var(--warn)" data-id="' + id + '" onclick="confirm_skip_task(this.dataset.id)">Skip</button>' +
    '<button class="btn bp" data-id="' + id + '" onclick="confirm_mark_done(this.dataset.id)">Mark Done</button></div>');
  setTimeout(function(){ var el = document.getElementById('mlog_note'); if (el) el.focus(); }, 50);
}
function confirm_mark_done(id) {
  var date_el = document.getElementById('mlog_date');
  var note_el = document.getElementById('mlog_note');
  var vol_el  = document.getElementById('mlog_vol');
  var det_el  = document.getElementById('mlog_detail');
  var cost_el = document.getElementById('mlog_cost');
  var done_date = (date_el && date_el.value) ? date_el.value : today_str();
  var parts = [];
  if (vol_el  && vol_el.value)  parts.push(vol_el.value + ' ' + (get_pref().vol === 'L' ? 'L' : 'gal') + ' changed');
  if (det_el  && det_el.value)  parts.push(det_el.value);
  if (note_el && note_el.value.trim()) parts.push(note_el.value.trim());
  var d = ld();
  var task = d.tasks.find(function(t){ return t.id === id; }); if (!task) { cm(); return; }
  var full_note = parts.join(' — ');
  var prev_last_done = task.last_done || null;
  var prev_next_due  = task.next_due  || null;
  d.tasks = d.tasks.map(function(t) {
    return t.id === id ? Object.assign({}, t, {last_done:done_date, next_due: t.dow && t.dow.length ? next_due_dow(done_date, t.dow) : next_due(done_date, t.freq), snooze_fire_at: null}) : t;
  });
  if (!Array.isArray(d.maint_log)) d.maint_log = [];
  var ml_entry = {id:gid(), tank_id:task.tank_id, task_id:id, task_name:task.name, task_type:task.type, date:done_date, notes:full_note, prev_last_done:prev_last_done, prev_next_due:prev_next_due};
  if (cost_el && cost_el.value) ml_entry.cost = parseFloat(cost_el.value) || 0;
  d.maint_log.push(ml_entry);
  sv(d); cm(); r_maint();
}
function confirm_skip_task(id) {
  var note_el = document.getElementById('mlog_note');
  var note = note_el ? note_el.value.trim() : '';
  var d = ld(), today = today_str();
  var task = d.tasks.find(function(t){ return t.id === id; }); if (!task) { cm(); return; }
  var prev_last_done = task.last_done || null;
  var prev_next_due  = task.next_due  || null;
  d.tasks = d.tasks.map(function(t) {
    return t.id === id ? Object.assign({}, t, {next_due: t.dow && t.dow.length ? next_due_dow(today, t.dow) : next_due(today, t.freq), snooze_fire_at: null}) : t;
  });
  if (!Array.isArray(d.maint_log)) d.maint_log = [];
  d.maint_log.push({id:gid(), tank_id:task.tank_id, task_id:id, task_name:task.name, task_type:task.type, date:today, notes:note, skipped:true, prev_last_done:prev_last_done, prev_next_due:prev_next_due});
  sv(d); cm(); r_maint();
}
function do_snooze_task(id) {
  om('<div class="ctitle" style="margin-bottom:12px">Snooze reminder</div>' +
     '<p style="margin:0 0 16px;font-size:14px;color:var(--muted)">Remind me again in:</p>' +
     '<div style="display:flex;gap:8px;flex-wrap:wrap">' +
     '<button class="btn bp" data-id="' + id + '" data-h="2" onclick="snooze_task(this.dataset.id,this.dataset.h)">2 hours</button>' +
     '<button class="btn bp" data-id="' + id + '" data-h="3" onclick="snooze_task(this.dataset.id,this.dataset.h)">3 hours</button>' +
     '<button class="btn bp" data-id="' + id + '" data-h="6" onclick="snooze_task(this.dataset.id,this.dataset.h)">6 hours</button>' +
     '</div>' +
     '<div style="margin-top:12px"><button class="btn bg" onclick="cm()">Cancel</button></div>');
}
function snooze_task(id, hours) {
  var d = ld();
  var fire_at = new Date(Date.now() + (parseInt(hours) || 2) * 3600000).toISOString().slice(0, 13);
  d.tasks = d.tasks.map(function(t) {
    return t.id === id ? Object.assign({}, t, {snooze_fire_at: fire_at}) : t;
  });
  sv(d); cm(); r_maint();
}
function del_mlog(id) {
  var d = ld();
  var entry = (d.maint_log || []).find(function(x){ return x.id === id; });
  if (entry && entry.res_id && entry.res_dose_ml > 0) {
    d.reservoirs = (d.reservoirs || []).map(function(r) {
      if (r.id !== entry.res_id) return r;
      var rem = reservoir_remaining(r);
      var cur_ml = rem ? rem.remaining_ml : (r.snapshot_ml || 0);
      var restored = Math.round((cur_ml + entry.res_dose_ml) * 10) / 10;
      return Object.assign({}, r, {snapshot_ml: restored, snapshot_date: today_str()});
    });
  }
  if (entry && entry.task_id && entry.prev_next_due) {
    d.tasks = (d.tasks || []).map(function(t) {
      if (t.id !== entry.task_id) return t;
      return Object.assign({}, t, {last_done: entry.prev_last_done || null, next_due: entry.prev_next_due});
    });
  }
  d.maint_log = (d.maint_log || []).filter(function(x){ return x.id !== id; });
  sv(d); r_maint();
}
function mlog_color(type) {
  var t = (type || '').toLowerCase();
  if (t === 'water change')               return '#2196f3';
  if (t.indexOf('fertilizer refill') !== -1) return '#81c784';
  if (t.indexOf('fertilizer') !== -1)     return '#4caf50';
  if (t.indexOf('filter') !== -1)         return '#ff9800';
  if (t.indexOf('gravel') !== -1)         return '#795548';
  if (t.indexOf('glass') !== -1)          return '#03a9f4';
  if (t.indexOf('pruning') !== -1)        return '#8bc34a';
  if (t.indexOf('water test') !== -1 || t === 'test') return '#00bcd4';
  if (t.indexOf('treatment') !== -1)      return '#e91e63';
  if (t.indexOf('co2') !== -1)            return '#9c27b0';
  if (t.indexOf('equipment') !== -1)      return '#607d8b';
  return '#9e9e9e';
}
function cal_nav(dir) {
  var now = new Date();
  if (_cal_year === null) { _cal_year = now.getFullYear(); _cal_month = now.getMonth(); }
  _cal_month += dir;
  if (_cal_month > 11) { _cal_month = 0; _cal_year++; }
  if (_cal_month < 0)  { _cal_month = 11; _cal_year--; }
  _cal_sel = null;
  r_maint();
}
function show_cal_day(ds) {
  _cal_sel = ds;
  var d = ld(), tid = at();
  var entries = (d.maint_log || []).filter(function(x){ return x.tank_id === tid && x.date === ds; });
  var el = document.getElementById('cal_detail');
  if (!el) return;
  if (!entries.length) { el.innerHTML = ''; return; }
  var h = '<div style="border-top:1px solid #e0e0e0;padding-top:10px">';
  h += '<div style="font-size:11px;font-weight:700;color:var(--mid);text-transform:uppercase;letter-spacing:0.5px;margin-bottom:6px">' + ds + '</div>';
  entries.forEach(function(e) {
    var col = mlog_color(e.task_type);
    h += '<div style="display:flex;align-items:flex-start;gap:8px;padding:6px 0;border-bottom:1px solid #f4f4f4">';
    h += '<span style="width:10px;height:10px;border-radius:50%;background:' + col + ';flex-shrink:0;margin-top:3px"></span>';
    h += '<div style="flex:1;min-width:0">';
    h += '<div style="font-size:13px;font-weight:600">' + esc(e.task_name) + (e.skipped ? ' <span class="pill pwarn" style="font-size:10px">Skipped</span>' : '') + '</div>';
    if (e.task_type) h += '<div style="font-size:11px;color:var(--muted)">' + esc(e.task_type) + '</div>';
    if (e.notes)     h += '<div style="font-size:12px;color:var(--muted);margin-top:2px">' + esc(e.notes) + '</div>';
    h += '</div>';
    h += '<button class="btn bd bs" style="font-size:11px" data-lid="' + e.id + '" onclick="del_mlog(this.dataset.lid)">&#x2715;</button>';
    h += '</div>';
  });
  h += '</div>';
  el.innerHTML = h;
}
function do_add_mlog() {
  var tid = at(), salt = is_salt(tid);
  var fert_type = salt ? 'Additive' : 'Fertilizer';
  var type_opts = (salt ? ['Water Change','Filter Clean','Glass Wipe',fert_type,'Water Test','Equipment Service','Other'] : ['Water Change','Filter Clean','Gravel Vac','Glass Wipe',fert_type,'Pruning','Water Test','Equipment Service','Other'])
    .map(function(o){ return '<option>' + o + '</option>'; }).join('');
  var d = ld();
  var tank_res = (d.reservoirs||[]).filter(function(r){ return r.tank_id === tid && r.daily_dose_ml; });
  var fert_wrap = '';
  if (tank_res.length) {
    var res_opts = '<option value="">-- manual / not from reservoir --</option>' +
      tank_res.map(function(r){
        return '<option value="' + r.id + '" data-daily="' + (r.daily_dose_ml||0) + '" data-rname="' + esc(r.name) + '">' + esc(r.name) + ' (' + (r.daily_dose_ml||'?') + ' ml/day)</option>';
      }).join('');
    fert_wrap = '<div id="mlog_fert_wrap" style="display:none;background:#e8f4fb;border-radius:6px;padding:8px 10px;margin-top:4px">' +
      '<div style="font-size:12px;font-weight:600;margin-bottom:6px">Deduct from reservoir?</div>' +
      '<select id="mlog_res_sel" onchange="mlog_res_pick(this)" style="width:100%;margin-bottom:4px;box-sizing:border-box">' + res_opts + '</select>' +
      '<div id="mlog_res_amt_wrap" style="display:none">' +
      fg('Amount dosed (ml)', '<input type="number" id="mlog_res_amt" name="mlog_dose_ml" step="0.1" min="0.1" placeholder="ml" style="width:100px">') +
      '</div></div>';
  }
  om('<div class="mtitle">Log Activity</div>' +
    '<form onsubmit="sub_add_mlog(event)">' +
    '<div class="frow">' +
    fg('Type', '<select name="type" data-ftype="' + fert_type + '" onchange="tog_mlog_fert(this.value,this.dataset.ftype)">' + type_opts + '</select>') +
    fg('Activity', '<input type="text" id="mlog_act_name" name="name" placeholder="e.g. 30% water change" required>') +
    '</div><div class="frow">' +
    fg('Date', '<input type="date" name="date" value="' + today_str() + '" required>') +
    fg('Notes', '<input type="text" name="notes" placeholder="Optional">') +
    '</div>' +
    fert_wrap +
    '<div class="mact"><button type="button" class="btn bg" onclick="cm()">Cancel</button><button type="submit" class="btn bp">Save Log</button></div>' +
    '</form>');
}
function tog_mlog_fert(val, fert_type) {
  var ft = fert_type || 'Fertilizer';
  var wrap = document.getElementById('mlog_fert_wrap');
  if (wrap) wrap.style.display = val === ft ? '' : 'none';
  if (val !== ft) {
    var sel = document.getElementById('mlog_res_sel');
    if (sel) sel.value = '';
    var amt_wrap = document.getElementById('mlog_res_amt_wrap');
    if (amt_wrap) amt_wrap.style.display = 'none';
  }
}
function mlog_res_pick(sel) {
  var name_el = document.getElementById('mlog_act_name');
  var amt_wrap = document.getElementById('mlog_res_amt_wrap');
  var amt_inp = document.getElementById('mlog_res_amt');
  var opt = sel.options[sel.selectedIndex];
  if (sel.value) {
    if (amt_wrap) amt_wrap.style.display = '';
    if (amt_inp && opt.dataset.daily) amt_inp.value = opt.dataset.daily;
    if (name_el) name_el.value = 'Dosed: ' + (opt.dataset.rname || opt.text);
  } else {
    if (amt_wrap) amt_wrap.style.display = 'none';
    if (amt_inp) amt_inp.value = '';
    if (name_el && name_el.value.indexOf('Dosed: ') === 0) name_el.value = '';
  }
}
function sub_add_mlog(e) {
  e.preventDefault(); var f = e.target;
  var d = ld();
  if (!Array.isArray(d.maint_log)) d.maint_log = [];
  d.maint_log.push({id:gid(), tank_id:at(), task_id:null, task_name:f.name.value, task_type:f.type.value, date:f.date.value, notes:f.notes.value.trim()});
  var res_sel = document.getElementById('mlog_res_sel');
  var dose_inp = document.getElementById('mlog_res_amt');
  if (res_sel && res_sel.value && dose_inp) {
    var rid = res_sel.value;
    var dose_ml = parseFloat(dose_inp.value) || 0;
    if (dose_ml > 0) {
      var res = (d.reservoirs||[]).find(function(x){return x.id===rid;});
      if (res) {
        var rem = reservoir_remaining(res);
        var cur_ml = rem ? rem.remaining_ml : (res.snapshot_ml || 0);
        var new_snap = Math.max(0, Math.round((cur_ml - dose_ml) * 10) / 10);
        d.reservoirs = d.reservoirs.map(function(x){
          return x.id===rid ? Object.assign({},x,{snapshot_ml:new_snap, snapshot_date:today_str()}) : x;
        });
        // store on the log entry so delete can reverse it
        d.maint_log[d.maint_log.length - 1].res_id = rid;
        d.maint_log[d.maint_log.length - 1].res_dose_ml = dose_ml;
      }
    }
  }
  sv(d); cm(); r_maint();
}

// ===== WATER LOG =====
function add_water(tid, date, tf, nh3, no2, no3, ph, gh, notes, ca, mg, phosphate, tds, kh, co2_on, salinity) {
  var d = ld();
  d.water.push({id:gid(), tank_id:tid, date:date, temp_f:pn(tf), ammonia:pn(nh3), nitrite:pn(no2), nitrate:pn(no3), ph:pn(ph), gh:pn(gh), notes:notes||'', calcium:pn(ca), magnesium:pn(mg), phosphate:pn(phosphate), tds:pn(tds), kh:kh!=null?pn(kh):null, co2_on:co2_on===true?true:null, salinity:pn(salinity)});
  sv(d);
}
function del_water(id) {
  if (!confirm('Delete this water log entry? Cannot be undone.')) return;
  var d = ld(); d.water = d.water.filter(function(x){return x.id!==id;}); sv(d);
}
function get_water(tid) {
  return ld().water.filter(function(x){return x.tank_id===tid;}).sort(function(a,b){return a.date<b.date?-1:1;});
}
function last_r(tid) { var w = get_water(tid); return w.length ? w[w.length-1] : null; }

// ===== BIOLOAD =====
function calc_bioload(tid) {
  var d = ld(), sp_all = get_sp(d, tid), salt = is_salt(tid), total = 0;
  d.stock.filter(function(x){ return x.tank_id === tid; }).forEach(function(s) {
    var sp = sp_all[s.species_id];
    // For saltwater, only fish contribute to bioload — corals and cleanup crew are excluded
    if (sp) {
      if (salt && (sp.type === 'coral' || (sp.type === 'invert' && sp.cuc))) return;
      total += (sp.bioload || 2) * s.qty * (sp.inv ? 0.3 : 1);
    }
  });
  return Math.round(total);
}
function calc_space_score(tid) {
  var d = ld(), sp_all = get_sp(d, tid), total = 0;
  var qty_by_sp = {};
  d.stock.filter(function(x){ return x.tank_id === tid && !x.preview; })
    .forEach(function(s){ qty_by_sp[s.species_id] = (qty_by_sp[s.species_id] || 0) + s.qty; });
  Object.keys(qty_by_sp).forEach(function(sp_id) {
    var sp = sp_all[sp_id];
    if (!sp || sp.inv) return;
    var qty = qty_by_sp[sp_id];
    var sz = sp.size_in || 2;
    var act_mult = sp.activity === 'high' ? 1.4 : sp.activity === 'low' ? 0.7 : 1.0;
    var ter_mult = sp.territorial ? 1.3 : 1.0;
    var school_mult = (sp.min_fish && qty >= sp.min_fish) ? 0.8 : 1.0;
    var gal = sz <= 1.0 ? 0.5 : sz <= 1.5 ? 0.75 : sz <= 3 ? sz * 1.0 : sz <= 6 ? sz * 1.5 : sz * 2.5;
    total += Math.max(gal * act_mult * ter_mult * school_mult * qty, sp.min_gal || 0);
  });
  return Math.round(total * 10) / 10;
}
function get_zone_mult(tid) {
  var d = ld(), sp_all = get_sp(d, tid), zones = {};
  d.stock.filter(function(x){ return x.tank_id === tid && !x.preview; }).forEach(function(s) {
    var sp = sp_all[s.species_id]; if (!sp || sp.inv) return;
    var z = sp.zone || 'mid';
    if (z === 'surface' || z === 'mid' || z === 'bottom') zones[z] = true;
  });
  var zc = Object.keys(zones).length;
  return zc >= 3 ? 1.3 : zc === 2 ? 1.15 : 1.0;
}
function max_space(gallons, substrate_liters, zone_mult) {
  var sub_gal = (substrate_liters || 0) / 3.78541;
  return Math.max(1, (gallons - sub_gal) * (zone_mult || 1.0));
}
function max_bioload(gallons, plant_score, substrate_liters) {
  var sub_gal = (substrate_liters || 0) / 3.78541;
  var eff_gal = Math.max(1, gallons - sub_gal);
  // Score tiers: very_high=3, high=2, medium=1, low=0.5 per plant
  var mult = plant_score >= 10 ? 1.4 : plant_score >= 6 ? 1.3 : plant_score >= 3 ? 1.2 : plant_score >= 1 ? 1.1 : 1.0;
  return Math.max(1, Math.round(eff_gal * 1.5 * mult));
}
function bioload_cls(cur, max_val) {
  if (max_val === 0) return 'muted';
  var pct = cur / max_val;
  if (pct <= 0.7) return 'ok';
  if (pct <= 1.0) return 'warn';
  return 'danger';
}

// ===== EQUIPMENT HELPERS =====
function get_filter_mult(tid) {
  var d = ld();
  var tank = d.tanks.find(function(t){ return t.id === tid; });
  if (!tank || !tank.gallons) return 1.0;
  var filters = d.equip.filter(function(x){
    return x.tank_id === tid && x.type === 'Filter' && x.config && x.config.flow_gph > 0;
  });
  if (!filters.length) return 1.0;
  var total_gph = 0;
  filters.forEach(function(f){ total_gph += (f.config.flow_gph || 0); });
  var turnover = total_gph / tank.gallons;
  if (turnover < 4) return 0.85;
  if (turnover > 6) return 1.1;
  return 1.0;
}
function get_light_hours(tid) {
  var d = ld(), max_h = 0;
  d.equip.filter(function(x){ return x.tank_id === tid && x.type === 'Light'; })
    .forEach(function(l){ if (l.config && l.config.hours > max_h) max_h = l.config.hours; });
  return max_h;
}
function get_co2_info(tid) {
  var d = ld();
  var co2 = d.equip.filter(function(x){ return x.tank_id === tid && x.type === 'CO2 System'; });
  if (!co2.length) return null;
  var cfg = co2[0].config || {};
  return {type: cfg.co2_type || 'CO2', hours: cfg.hours || 0, bps: cfg.bps || 0};
}
function get_tank_type(tid) {
  var d = ld(), t = d.tanks.find(function(x){ return x.id === tid; });
  return (t && t.tank_type) || 'fresh';
}
function is_salt(tid) { return get_tank_type(tid) === 'salt'; }
function is_reef(tid) {
  if (!is_salt(tid)) return false;
  var d = ld(), t = d.tanks.find(function(x){ return x.id === tid; });
  return t && t.salt_subtype === 'reef';
}
function sg_to_ppt(sg) { return Math.round((sg - 1) * 1025.9 * 10) / 10; }
function ppt_to_sg(ppt) { return Math.round((ppt / 1025.9 + 1) * 10000) / 10000; }
function get_equip_types(tid) {
  if (is_salt(tid)) return ['Protein Skimmer','Filter','Heater','Light','Powerhead / Wave Maker','ATO (Auto Top-Off)','Sump','Refugium','Dosing Pump','UV Sterilizer','Thermometer','Other'];
  return ['Filter','Heater','Light','CO2 System','CO2 Drop Checker','Pump','Substrate','Thermometer','Other'];
}

function add_rec_task(type, name, freq, rdow) {
  var dow = null;
  try { if (rdow && rdow !== 'null') dow = JSON.parse(rdow); } catch(x) {}
  add_task(at(), type, name, parseInt(freq)||7, today_str(), 'Recommended task', undefined, undefined, dow);
  r_maint();
}

// ===== RECOMMENDATIONS ENGINE =====
function overlap(tid) {
  var d = ld(), sp_all = get_sp(d, tid), items = d.stock.filter(function(x){return x.tank_id===tid;});
  if (!items.length) return null;
  var tmi=-Infinity,tma=Infinity,pmi=-Infinity,pma=Infinity,gmi=-Infinity,gma=Infinity,sl=[],pl_names=[];
  items.forEach(function(s) {
    var sp = sp_all[s.species_id]; if (!sp) return;
    sl.push(Object.assign({sid: s.species_id}, sp));
    tmi=Math.max(tmi,sp.tmin); tma=Math.min(tma,sp.tmax);
    pmi=Math.max(pmi,sp.pmin); pma=Math.min(pma,sp.pmax);
    gmi=Math.max(gmi,sp.gmin); gma=Math.min(gma,sp.gmax);
  });
  // Include plant temperature requirements in the overlap
  d.plants.filter(function(x){return x.tank_id===tid;}).forEach(function(p) {
    var pl = _pl[p.plant_id]; if (!pl || pl.tmin == null) return;
    tmi=Math.max(tmi,pl.tmin); tma=Math.min(tma,pl.tmax);
    pl_names.push(pl.name);
  });
  var param_ok = tmi<=tma && pmi<=pma && gmi<=gma;
  var beh_ok = !sl.some(function(a,i){ return sl.slice(i+1).some(function(b){ return !!behavior_incompat(a.sid,a,b.sid,b); }); });
  return {sl:sl, pl_names:pl_names, temp:{min:tmi,max:tma,ok:tmi<=tma}, ph:{min:pmi,max:pma,ok:pmi<=pma}, gh:{min:gmi,max:gma,ok:gmi<=gma}, all_ok:param_ok&&beh_ok};
}
// Returns species in sl whose individual range is violated by raw for the given key
function find_affected(sl, k, raw, tid) {
  var out = [], seen = {}, salt = is_salt(tid || at());
  if (!sl || !sl.length || raw === null || raw === undefined) return out;
  sl.forEach(function(sp) {
    if (seen[sp.sid]) return;
    var lo, hi;
    if (k === 'temp_f') { lo = sp.tmin; hi = sp.tmax; }
    else if (k === 'ph')  { lo = sp.pmin; hi = sp.pmax; }
    else if (k === 'gh' && !salt)  { lo = sp.gmin; hi = sp.gmax; }
    else if (k === 'salinity' && salt) { lo = sp.gmin; hi = sp.gmax; }
    else return;
    if (raw > hi)       { seen[sp.sid] = 1; out.push({name: sp.name, dir: 'max', val: k === 'temp_f' ? d_t(hi) : hi}); }
    else if (raw < lo)  { seen[sp.sid] = 1; out.push({name: sp.name, dir: 'min', val: k === 'temp_f' ? d_t(lo) : lo}); }
  });
  return out;
}
function behavior_incompat(sid_a, sp_a, sid_b, sp_b) {
  // Check incompat dict on both species (bidirectional)
  if (sp_a.incompat && sp_a.incompat[sid_b]) return sp_a.incompat[sid_b];
  if (sp_b.incompat && sp_b.incompat[sid_a]) return sp_b.incompat[sid_a];
  // Turtle eats any non-turtle
  if (sp_a.eats_fish && sp_b.type !== 'Turtle') return sp_a.name + ' eats fish — cannot be kept with ' + sp_b.name + '.';
  if (sp_b.eats_fish && sp_a.type !== 'Turtle') return sp_b.name + ' eats fish — cannot be kept with ' + sp_a.name + '.';
  return null;
}
function bad_pairs(sl, tid) {
  var c = [], salt = is_salt(tid || at());
  for (var i=0; i<sl.length; i++) for (var j=i+1; j<sl.length; j++) {
    var a=sl[i], b=sl[j], ps=[], beh=null;
    if (Math.max(a.tmin,b.tmin)>Math.min(a.tmax,b.tmax)) ps.push('Temperature');
    if (Math.max(a.pmin,b.pmin)>Math.min(a.pmax,b.pmax)) ps.push('pH');
    if (Math.max(a.gmin,b.gmin)>Math.min(a.gmax,b.gmax)) ps.push(salt ? 'Salinity' : 'Hardness');
    beh = behavior_incompat(a.sid, a, b.sid, b);
    if (ps.length || beh) c.push({a:a.name, b:b.name, ps:ps, beh:beh});
  }
  return c;
}
function cls_val(v, mn, mx, tox) {
  if (v === null || v === undefined || v === '') return 'muted';
  if (tox) { if (v > 0.5) return 'danger'; if (v > 0) return 'warn'; return 'ok'; }
  if (mn === null || mx === null) return 'muted';
  if (v >= mn && v <= mx) return 'ok';
  var buf = (mx - mn) * 0.2;
  return (v >= mn-buf && v <= mx+buf) ? 'warn' : 'danger';
}
function pill(c) {
  var lbl = c === 'muted' ? 'NO DATA' : c.toUpperCase();
  return '<span class="pill p' + c + '">' + lbl + '</span>';
}
function pill_lbl(c, lbl) {
  return '<span class="pill p' + c + '">' + lbl + '</span>';
}

// ===== CHART =====
var ch_inst = null;
function draw_chart(tid, param) {
  var entries = get_water(tid);
  if (ch_inst) { ch_inst.destroy(); ch_inst = null; }
  var cv = document.getElementById('wc');
  if (!cv || entries.length < 2) return;
  var lmap = {temp_f:'Temperature (' + t_lbl() + ')', ammonia:'Ammonia TAN (ppm)', nitrite:'Nitrite (ppm)', nitrate:'Nitrate (ppm)', ph:'pH', gh:'Hardness (GH)', uia:'Ammonia UIA (ppm)', salinity:'Salinity (ppt)'};

  // Reference lines: {v, color, label}
  var temp_refs = [];
  var rng = overlap(tid);
  if (rng && rng.temp.ok) {
    temp_refs = [
      {v: d_t(rng.temp.min), color:'#3ab87a', label:'Species min'},
      {v: d_t(rng.temp.max), color:'#3ab87a', label:'Species max'}
    ];
  }
  var all_refs = {
    ammonia: [{v:0.25, color:'#e8a838', label:'Caution (0.25 ppm)'}, {v:0.5, color:'#e05252', label:'Danger (0.5 ppm)'}],
    nitrite: [{v:0.25, color:'#e8a838', label:'Caution (0.25 ppm)'}, {v:0.5, color:'#e05252', label:'Danger (0.5 ppm)'}],
    nitrate: is_reef(tid) ? [{v:5, color:'#3ab87a', label:'Reef ideal max (5 ppm)'}, {v:10, color:'#e8a838', label:'Reef caution max (10 ppm)'}] : [{v:20, color:'#3ab87a', label:'Ideal max (20 ppm)'}, {v:40, color:'#e8a838', label:'Caution max (40 ppm)'}],
    ph:      [{v:6.5,  color:'#3ab87a', label:'Ideal min (6.5)'}, {v:7.5, color:'#3ab87a', label:'Ideal max (7.5)'}, {v:6.0, color:'#e8a838', label:'Caution min (6.0)'}, {v:8.0, color:'#e8a838', label:'Caution max (8.0)'}],
    gh:      [{v:4,    color:'#3ab87a', label:'Ideal min (4 dGH)'}, {v:12, color:'#3ab87a', label:'Ideal max (12 dGH)'}, {v:2, color:'#e8a838', label:'Caution min (2 dGH)'}, {v:15, color:'#e8a838', label:'Caution max (15 dGH)'}],
    temp_f:  temp_refs,
    uia:     [{v:0.02, color:'#e8a838', label:'Caution (0.02 ppm)'}, {v:0.05, color:'#e05252', label:'Danger (0.05 ppm)'}],
    salinity: [{v:33, color:'#3ab87a', label:'Ideal min (33 ppt)'}, {v:36, color:'#3ab87a', label:'Ideal max (36 ppt)'}, {v:30, color:'#e8a838', label:'Caution min (30 ppt)'}, {v:38, color:'#e05252', label:'Danger high (38 ppt)'}]
  };

  var refs = all_refs[param] || [];
  var n = entries.length;
  var datasets = [{
    label: lmap[param] || param,
    data: entries.map(function(e) {
      if (param === 'temp_f') return d_t(e[param]);
      if (param === 'uia') return calc_uia(e.ammonia, e.ph, e.temp_f);
      return e[param];
    }),
    borderColor: '#4db8d4', backgroundColor: 'rgba(77,184,212,0.12)',
    tension: 0.3, fill: true, pointRadius: 4, spanGaps: true, order: 1
  }];
  refs.forEach(function(r) {
    datasets.push({
      label: r.label,
      data: Array.apply(null, Array(n)).map(function(){ return r.v; }),
      borderColor: r.color, backgroundColor: 'transparent',
      borderWidth: 1.5, borderDash: [6, 4],
      pointRadius: 0, fill: false, tension: 0, order: 2
    });
  });

  ch_inst = new Chart(cv.getContext('2d'), {
    type: 'line',
    data: {labels: entries.map(function(e) { return e.date; }), datasets: datasets},
    options: {
      responsive: true, maintainAspectRatio: false,
      plugins: {
        legend: {
          display: refs.length > 0,
          labels: {boxWidth: 16, font: {size: 11}}
        },
        tooltip: {mode:'index', intersect:false}
      },
      scales: {
        x: {ticks: {maxTicksLimit: 8}},
        y: {beginAtZero: (param === 'ammonia' || param === 'nitrite' || param === 'nitrate')}
      }
    }
  });
}

// ===== EXPORT / IMPORT =====
async function do_settings() {
  var p = get_pref();
  om('<div class="mtitle">Settings &amp; Preferences</div>' +
    fg('Temperature', '<select id="pref_temp">' +
      '<option value="F"' + (p.temp === 'F' ? ' selected' : '') + '>Fahrenheit (\xB0F)</option>' +
      '<option value="C"' + (p.temp === 'C' ? ' selected' : '') + '>Celsius (\xB0C)</option>' +
      '</select>') +
    fg('Volume', '<select id="pref_vol">' +
      '<option value="gal"' + (p.vol === 'gal' ? ' selected' : '') + '>Gallons (gal)</option>' +
      '<option value="L"' + (p.vol === 'L' ? ' selected' : '') + '>Litres (L)</option>' +
      '</select>') +
    fg('Currency symbol', '<input type="text" id="pref_currency" value="' + esc(p.currency || '₹') + '" style="width:60px" placeholder="₹">') +
    '<div class="mact"><button class="btn bg" onclick="cm()">Cancel</button><button class="btn bp" onclick="sub_pref()">Save</button></div>' +
    '<hr style="margin:18px 0 14px;border:none;border-top:1px solid var(--border)">' +
    '<div style="font-weight:600;margin-bottom:10px">Data Backup</div>' +
    '<div style="display:flex;gap:8px">' +
      '<button class="btn bg" style="flex:1" onclick="export_data()">&#x2B07; Export JSON</button>' +
      '<button class="btn bg" style="flex:1" onclick="import_data()">&#x2B06; Import JSON</button>' +
    '</div>' +
    '<small style="color:var(--muted);font-size:11px;margin-top:8px;display:block">Export saves all your tanks, equipment, and logs as a file on your device.</small>' +
    '<div style="font-size:13px;font-weight:600;margin:12px 0 6px">Export Current Tank as CSV</div>' +
    '<div style="display:flex;gap:8px;flex-wrap:wrap">' +
      '<button class="btn bg bs" onclick="export_wlog_csv(at());cm()" style="flex:1">Water Log</button>' +
      '<button class="btn bg bs" onclick="export_maint_csv(at());cm()" style="flex:1">Maintenance Log</button>' +
      '<button class="btn bg bs" onclick="export_stock_csv(at());cm()" style="flex:1">Livestock</button>' +
    '</div>' +
    '<div style="margin-top:8px">' +
      '<button class="btn bg" style="width:100%" onclick="cm();share_tank_snap()">&#x1F517; Share Read-Only Tank Snapshot</button>' +
    '</div>' +
    '<hr style="margin:18px 0 14px;border:none;border-top:1px solid var(--border)">' +
    '<div style="font-weight:600;margin-bottom:10px">Notifications</div>' +
    '<div style="display:flex;align-items:center;justify-content:space-between;gap:8px">' +
      '<span style="font-size:13px">Daily maintenance reminders</span>' +
      '<button id="push_tog" class="btn bg" data-on="0" onclick="toggle_push()" style="min-width:80px">...</button>' +
    '</div>' +
    '<small style="color:var(--muted);font-size:11px;margin-top:8px;display:block">Sends a push notification when tasks are due. On iPhone, install the app to home screen first.</small>');
  push_status().then(function(on) {
    var btn = document.getElementById('push_tog');
    if (btn) { btn.dataset.on = on ? '1' : '0'; btn.textContent = on ? 'Disable' : 'Enable'; btn.className = on ? 'btn bd' : 'btn bp'; }
  });
}
function sub_pref() {
  var p = get_pref();
  p.temp = document.getElementById('pref_temp').value;
  p.vol  = document.getElementById('pref_vol').value;
  p.currency = document.getElementById('pref_currency').value || '₹';
  p.tz_offset = new Date().getTimezoneOffset();
  sv_pref(p);
  cm(); init();
}
function export_data() {
  var blob = new Blob([JSON.stringify({data: ld(), pref: get_pref()}, null, 2)], {type: 'application/json'});
  var a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'aquatracker-backup-' + today_str() + '.json';
  a.click();
  URL.revokeObjectURL(a.href);
}
function import_data() {
  var inp = document.createElement('input');
  inp.type = 'file';
  inp.accept = '.json';
  inp.onchange = function(e) {
    var file = e.target.files[0];
    if (!file) return;
    var reader = new FileReader();
    reader.onload = function(ev) {
      try {
        var parsed = JSON.parse(ev.target.result);
        var d = parsed.data || parsed;
        if (!d.tanks) { alert('Invalid backup file.'); return; }
        if (!confirm('This will replace all current data with the backup. Continue?')) return;
        if (parsed.pref && parsed.pref.temp) localStorage.setItem('aq_pref', JSON.stringify(parsed.pref));
        sv(d);
        cm();
        init();
      } catch(err) {
        alert('Could not read file: ' + err.message);
      }
    };
    reader.readAsText(file);
  };
  inp.click();
}
async function push_status() {
  if (!('serviceWorker' in navigator) || !('PushManager' in window)) return false;
  try {
    var reg = await navigator.serviceWorker.ready;
    var sub = await reg.pushManager.getSubscription();
    return !!sub && Notification.permission === 'granted';
  } catch(e) { return false; }
}
async function enable_push() {
  if (!('serviceWorker' in navigator) || !('PushManager' in window)) {
    alert('Push notifications are not supported in this browser. On iPhone, install the app to your home screen first.');
    return false;
  }
  var perm = await Notification.requestPermission();
  if (perm !== 'granted') { alert('Notification permission denied.'); return false; }
  try {
    var reg = await navigator.serviceWorker.ready;
    var existing = await reg.pushManager.getSubscription();
    if (existing) await existing.unsubscribe();
    var pub = await api_get('/api/push/pubkey');
    if (!pub || !pub.key) { alert('Push notifications not configured on server yet.'); return false; }
    var key_bytes = Uint8Array.from(atob(pub.key.replace(/-/g,'+').replace(/_/g,'/')), function(c){ return c.charCodeAt(0); });
    var sub = await reg.pushManager.subscribe({userVisibleOnly: true, applicationServerKey: key_bytes});
    var json = sub.toJSON();
    var res = await fetch('/api/push/subscribe', {
      method: 'POST',
      headers: {'Content-Type':'application/json', 'Authorization':'Bearer '+localStorage.getItem('aq_token')},
      body: JSON.stringify({endpoint: json.endpoint, p256dh: json.keys.p256dh, auth: json.keys.auth})
    });
    return res.ok;
  } catch(e) { alert('Could not enable notifications: ' + e.message); return false; }
}
async function disable_push() {
  try {
    var reg = await navigator.serviceWorker.ready;
    var sub = await reg.pushManager.getSubscription();
    if (sub) {
      await fetch('/api/push/unsubscribe', {
        method: 'POST',
        headers: {'Content-Type':'application/json', 'Authorization':'Bearer '+localStorage.getItem('aq_token')},
        body: JSON.stringify({endpoint: sub.endpoint})
      });
      await sub.unsubscribe();
    }
  } catch(e) {}
}
async function toggle_push() {
  var btn = document.getElementById('push_tog');
  if (!btn) return;
  btn.disabled = true;
  if (btn.dataset.on === '1') {
    await disable_push();
    btn.dataset.on = '0'; btn.textContent = 'Enable'; btn.className = 'btn bp';
  } else {
    var ok = await enable_push();
    if (ok) { btn.dataset.on = '1'; btn.textContent = 'Disable'; btn.className = 'btn bd'; }
  }
  btn.disabled = false;
}

// ===== HELPERS =====
function esc(s) {
  return s ? String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;') : '';
}
function fg(lbl, inp_html) { return '<div class="fg"><label>' + lbl + '</label>' + inp_html + '</div>'; }
function no_tank() {
  return '<div class="empty-s"><h2>No Tank Selected</h2><p>Add a tank using the button in the top bar.</p>' +
         '<button class="btn bp" onclick="do_add_tank()">Add Your First Tank</button></div>';
}
function fmt_local_date(d) {
  var m = d.getMonth() + 1, day = d.getDate();
  return d.getFullYear() + '-' + (m < 10 ? '0' : '') + m + '-' + (day < 10 ? '0' : '') + day;
}
function today_str() { return fmt_local_date(new Date()); }
function scard(l, v, s) {
  return '<div class="scard"><div class="slbl">' + l + '</div><div class="sval">' + v + '</div>' + (s ? '<div class="ssub">' + s + '</div>' : '') + '</div>';
}
function fgh(lbl, inp_html, hint) {
  return '<div class="fg"><label>' + lbl + '</label>' + inp_html +
    (hint ? '<small style="font-size:11px;color:var(--muted);margin-top:2px">' + hint + '</small>' : '') + '</div>';
}

// ===== CYCLE CARD =====
// ===== STARTUP METHOD TRACKER =====
function save_startup_method(method) {
  var d = ld(), tid = at();
  d.tanks = d.tanks.map(function(t) {
    if (t.id !== tid) return t;
    var patch = {startup_method: method};
    // Only set start date once, when method is first picked
    if (!t.startup_date && method) patch.startup_date = today_str();
    return Object.assign({}, t, patch);
  });
  sv(d); r_dash();
}
function save_startup_date(date_str) {
  var d = ld(), tid = at();
  d.tanks = d.tanks.map(function(t) {
    return t.id === tid ? Object.assign({}, t, {startup_date: date_str}) : t;
  });
  sv(d); r_dash();
}
function mark_startup_done() {
  var d = ld(), tid = at();
  d.tanks = d.tanks.map(function(t) {
    return t.id === tid ? Object.assign({}, t, {startup_done: true}) : t;
  });
  sv(d); r_dash();
}
function r_startup_card(tid) {
  var d = ld();
  var tank = d.tanks.find(function(t){ return t.id === tid; }); if (!tank) return '';
  var age = Math.floor((Date.now() - new Date(tank.setup_date + 'T00:00:00').getTime()) / 86400000);
  if (age > 270 || tank.cycled) return '';

  var method = tank.startup_method || '';
  if (tank.startup_done) return '';
  if (!method || method === 'standard') return '';

  var start_d = tank.startup_date || tank.setup_date;
  var elapsed = Math.max(0, Math.floor((Date.now() - new Date(start_d + 'T00:00:00').getTime()) / 86400000));

  if (method === 'dark') {
    // Dark Start: ~7 weeks total before fish can be added
    // Phase 0: Setup (day 0)        — fill tank, block all light, run filter, add ammonia source
    // Phase 1: Dark cycling (1-28)  — complete blackout while bacteria establish + cycling begins
    // Phase 2: Light intro (29-42)  — gradual photoperiod increase, watch for algae
    // Phase 3: Verify water (43+)   — confirm NH3 & NO2 = 0, nitrate present, safe for fish
    var total = 49; // 7 weeks as reference for the progress bar
    var pct = Math.min(100, Math.round(elapsed / total * 100));
    var steps = ['Setup', 'Dark cycling', 'Light intro', 'Verify water', 'Add fish'];
    var cur_step, color, phase_lbl, phase_desc, tip;

    if (elapsed < 1) {
      cur_step = 0; color = '#9ca3af'; phase_lbl = 'Day 0 — Setup';
      phase_desc = 'Fill the tank with dechlorinated water. Turn off ALL lights immediately and cover the tank if natural light enters the room. Start the filter now — cycling begins in the dark. Add your ammonia source (pure ammonia, fish food, or established media) to feed the bacteria. CO2 off.';
      tip = null;
    } else if (elapsed < 29) {
      var rem = 28 - elapsed;
      cur_step = 1; color = '#1a6b8a'; phase_lbl = 'Dark cycling — day ' + elapsed + ' of 28';
      phase_desc = rem + ' day' + (rem !== 1 ? 's' : '') + ' remaining. Tank is in complete darkness while beneficial bacteria establish on the filter media and substrate. Cycling is running simultaneously — test NH3, NO2, and NO3 every 3-4 days (open the lid briefly with the lights off, or use a torch). Do not turn the lights on.';
      tip = '<span style="font-size:16px">&#x1F506;</span><span style="font-size:13px;font-weight:600">Lights OFF for ' + rem + ' more day' + (rem !== 1 ? 's' : '') + '</span><span style="font-size:12px;color:var(--muted)"> — test water in the dark with a torch</span>';
    } else if (elapsed < 43) {
      var rem = 42 - elapsed;
      cur_step = 2; color = '#e8a838'; phase_lbl = 'Light introduction — day ' + elapsed;
      phase_desc = 'Start with 4-5 hours of light per day and increase by 1 hour every 3 days (target: 8-10 hrs/day). Watch closely for algae every single day — the dark period makes it unlikely, but catch any outbreak early. Reduce photoperiod immediately if algae appears. Keep testing water: NH3 and NO2 should be close to 0 by now.';
      tip = '<span style="font-size:14px">&#x1F331;</span><span style="font-size:13px">Algae alert period — inspect the tank daily. ' + rem + ' days until verification phase.</span>';
    } else {
      cur_step = 3; color = '#3ab87a'; phase_lbl = 'Verify water parameters';
      phase_desc = 'The dark start is complete. Before adding fish, confirm: Ammonia = 0 ppm, Nitrite = 0 ppm, Nitrate detectable (shows the cycle ran). Do a 30-50% water change to flush built-up nitrates, then add your first fish. Light schedule should now be 8-10 hours/day.';
      tip = '<span style="font-size:14px">&#x2705;</span><span style="font-size:13px;font-weight:600">Final check before fish:</span><span style="font-size:12px;color:var(--muted)"> NH3 = 0 ppm, NO2 = 0 ppm, NO3 present. Do a 30-50% water change, then add fish.</span>';
    }

    var h = '<div class="card" style="border-left:4px solid ' + color + '">';
    h += '<div class="ctitle">Dark Start Tracker <span class="pill" style="background:' + color + ';color:#fff;font-size:12px">' + phase_lbl + '</span></div>';
    h += '<div class="bl-bar"><div class="bl-fill" style="width:' + pct + '%;background:' + color + '"></div></div>';
    h += '<div style="display:flex;justify-content:space-between;font-size:10px;color:var(--muted);margin:3px 0 8px">';
    steps.forEach(function(s, i) {
      var cur = i === cur_step, done = i < cur_step;
      h += '<span style="' + (cur ? 'color:'+color+';font-weight:700' : done ? 'color:var(--ok)' : '') + '">' + s + '</span>';
    });
    h += '</div>';
    h += '<p style="font-size:13px;line-height:1.5">' + esc(phase_desc) + '</p>';

    // Parameter warnings based on last water reading (substrate method hardcoded for dark start)
    if (elapsed >= 1 && cur_step < 3) {
      // Dark start always uses active substrate as the ammonia source — method is fixed, no selector needed
      var cm = 'substrate';
      var cycle_lbl = 'Fishless — active substrate';
      // Parameter warnings based on last water reading
      var wentries = get_water(tid);
      var wlast = wentries.length ? wentries[wentries.length - 1] : null;
      var wnh3 = wlast ? wlast.ammonia : null;
      var wno2 = wlast ? wlast.nitrite : null;
      var pref = get_pref();
      var wc_vol = function(pct) {
        var v = pref.vol === 'L' ? tank.liters : tank.gallons;
        var u = pref.vol === 'L' ? 'L' : 'gal';
        return '~' + Math.round(v * pct) + u;
      };
      var cwarns = [];
      // Dark start is always fishless — no fish-in branch
      if (cm === 'substrate') {
        // Active substrate (ADA Amazonia etc.) releases ammonia naturally — no dosing needed
        if (wnh3 !== null && wnh3 < 1) cwarns.push({level:'warn', msg:'Ammonia is ' + wnh3 + ' ppm — still building up from the substrate. Normal in the first 1-2 weeks. No action needed yet.'});
        if (wnh3 !== null && wnh3 > 6) cwarns.push({level:'warn', msg:'Ammonia is ' + wnh3 + ' ppm — unusually high from the substrate. Do a small 20% water change to dilute slightly, then monitor.'});
      } else if (cm === 'ammonia') {
        if (wnh3 !== null && wnh3 < 1) cwarns.push({level:'warn', msg:'Ammonia is only ' + wnh3 + ' ppm — too low to seed bacteria. Dose pure ammonia to reach 2-4 ppm (do this in the dark — no need to turn lights on).'});
        if (wnh3 !== null && wnh3 > 5) cwarns.push({level:'warn', msg:'Ammonia is ' + wnh3 + ' ppm — above 5 ppm may inhibit bacteria. Add fresh water to dilute down to 2-4 ppm.'});
      } else if (cm === 'food') {
        if (wnh3 !== null && wnh3 > 4) cwarns.push({level:'warn', msg:'Ammonia is ' + wnh3 + ' ppm — likely too much food decomposing. Remove visible food debris and reduce the amount added.'});
      } else if (cm === 'media') {
        if (wnh3 !== null && wnh3 > 2) cwarns.push({level:'warn', msg:'Ammonia is ' + wnh3 + ' ppm — bacteria need a food source. Add a small pinch of fish food daily to keep them active.'});
      } else {
        if (wnh3 !== null && wnh3 < 1) cwarns.push({level:'warn', msg:'Ammonia is only ' + wnh3 + ' ppm. Select your cycling method above for specific guidance on dosing.'});
        if (wnh3 !== null && wnh3 > 5) cwarns.push({level:'warn', msg:'Ammonia is ' + wnh3 + ' ppm — very high. Select your cycling method above for specific guidance.'});
      }
      cwarns.forEach(function(w) {
        var bg = w.level === 'danger' ? '#fdecea' : '#fef3d5';
        var bc = w.level === 'danger' ? 'var(--danger)' : 'var(--warn)';
        var ic = w.level === 'danger' ? '&#x1F6A8;' : '&#x26A0;&#xFE0F;';
        h += '<div style="display:flex;align-items:flex-start;gap:8px;margin-top:6px;background:' + bg + ';border-left:3px solid ' + bc + ';padding:8px 10px;border-radius:0 6px 6px 0">' +
             '<span style="font-size:14px">' + ic + '</span><span style="font-size:12px">' + w.msg + '</span></div>';
      });
      if (!cwarns.length && wlast && (wnh3 !== null || wno2 !== null)) {
        var ok_parts = [];
        if (wnh3 !== null) ok_parts.push('NH3: ' + wnh3 + ' ppm');
        if (wno2 !== null) ok_parts.push('NO2: ' + wno2 + ' ppm');
        h += '<div style="font-size:12px;color:var(--ok);margin-top:6px">&#x2713; Readings look good for a ' + (cycle_lbl === 'Not set' ? 'dark start cycle' : cycle_lbl.toLowerCase()) + ' — ' + ok_parts.join(', ') + '</div>';
      }
      if (wentries.length) {
        h += '<div style="display:flex;align-items:center;gap:8px;margin-top:8px;background:#e8f4fd;border-left:3px solid #4db8d4;padding:8px 10px;border-radius:0 6px 6px 0">' +
             '<span style="font-size:16px">&#x1F9EA;</span>' +
             '<span style="font-size:13px;font-weight:600">Test every 3-4 days</span>' +
             '<span style="font-size:12px;color:var(--muted)"> — NH3, NO2, NO3 (test in the dark or with a low torch)</span></div>';
      }
    }

    if (tip) {
      h += '<div style="display:flex;align-items:center;gap:8px;margin-top:8px;background:#e8f4fd;border-left:3px solid ' + color + ';padding:8px 10px;border-radius:0 6px 6px 0">' + tip + '</div>';
    }

    // Nitrogen cycle sub-tracker (cycle runs simultaneously during the dark period)
    var cyc_ds = cycle_status(tid);
    var cyc_steps = ['Pre-cycle', 'NH3 spike', 'NO2 spike', 'NO2 falling', 'Cycled'];
    var cyc_descs = [
      'Log your first NH3 and NO2 test to begin tracking.',
      'Ammonia detected — bacteria are seeding. Keep testing every 3-4 days, do not do water changes.',
      'Nitrite spike — NH3 bacteria established. NO2 bacteria now multiplying. Both still toxic.',
      'Ammonia falling, nitrite still present. End is near — test every 2 days.',
      'NH3 and NO2 both at 0 with nitrate building. Cycle is complete!'
    ];
    h += '<div style="margin-top:12px;padding:10px 12px;background:#f0f6ff;border-radius:8px;border-left:3px solid ' + cyc_ds.color + '">';
    h += '<div style="font-size:12px;font-weight:600;color:var(--mid);margin-bottom:6px">Nitrogen Cycle <span class="pill" style="background:' + cyc_ds.color + ';color:#fff;font-size:10px;font-weight:700;margin-left:4px">' + cyc_ds.label + '</span></div>';
    h += '<div class="bl-bar"><div class="bl-fill" style="width:' + cyc_ds.pct + '%;background:' + cyc_ds.color + '"></div></div>';
    h += '<div style="display:flex;justify-content:space-between;font-size:10px;color:var(--muted);margin:3px 0 6px">';
    cyc_steps.forEach(function(s, i) {
      var cur = i === cyc_ds.phase, done = i < cyc_ds.phase;
      h += '<span style="' + (cur ? 'color:' + cyc_ds.color + ';font-weight:700' : done ? 'color:var(--ok)' : '') + '">' + s + '</span>';
    });
    h += '</div>';
    h += '<div style="font-size:12px;color:var(--muted)">' + cyc_descs[cyc_ds.phase] + '</div>';
    h += '</div>';

    h += '<p style="font-size:12px;color:var(--muted);margin-top:8px;background:#f5f8fb;padding:8px 10px;border-radius:6px">' +
         '<strong>Timeline:</strong> 4 weeks dark → 2 weeks light intro → confirm water → add fish. ' +
         'Total: ~7 weeks. Cycling happens during the dark period, so no extra cycling time is needed afterward.</p>';
    h += '<div style="margin-top:8px;display:flex;gap:8px;flex-wrap:wrap;align-items:center">';
    h += '<button class="btn bg bs" onclick="mark_startup_done()">Mark complete — ready to add fish</button>';
    h += '<div style="display:flex;align-items:center;gap:6px;font-size:12px;color:var(--muted)">Started: <input type="date" value="' + start_d + '" style="font-size:12px;padding:2px 6px;border-radius:4px;border:1px solid #ccc" onchange="save_startup_date(this.value)"></div>';
    h += '</div></div>';
    return h;
  }

  if (method === 'dry') {
    // Dry Start: ~12 weeks total before fish can be added
    // Phase 0: Plant emersed (0-6)     — no water, moist substrate, seal for humidity
    // Phase 1: Emersed growth (7-41)   — mist daily, roots establishing, lights on
    // Phase 2: Flood tank (42-44)      — slowly fill over 1-2 days, start filter
    // Phase 3: Nitrogen cycle (45+)    — standard cycling, 4-8 weeks, then fish
    var total = 84; // 12 weeks reference
    var pct = Math.min(100, Math.round(elapsed / total * 100));
    var steps = ['Plant emersed', 'Growth', 'Flood', 'Nitrogen cycle', 'Add fish'];
    var cur_step, color, phase_lbl, phase_desc, tip;

    if (elapsed < 7) {
      cur_step = 0; color = '#3ab87a'; phase_lbl = 'Day ' + elapsed + ' — Planting phase';
      phase_desc = 'No standing water yet. Plant directly into moist (not wet) substrate — roots should contact the soil. Lightly mist everything, then seal the top with cling wrap or a glass lid to trap humidity above 80%. Keep lights on 10-12 hours/day. CO2 is off — plants absorb CO2 directly from air.';
      tip = '<span style="font-size:14px">&#x1F4A7;</span><span style="font-size:13px">No water in tank yet. Just moist substrate + sealed lid for humidity.</span>';
    } else if (elapsed < 42) {
      var rem = 41 - elapsed;
      cur_step = 1; color = '#4db8d4'; phase_lbl = 'Emersed growth — day ' + elapsed + ' of 41';
      phase_desc = rem + ' day' + (rem !== 1 ? 's' : '') + ' remaining. Mist the plants twice daily with dechlorinated water. Look for new leaf or runner growth — this means roots are establishing in the substrate. Remove any white mould immediately. Keep the lid sealed between mistings. Light: 10-12 hrs/day.';
      tip = '<span style="font-size:16px">&#x1F4A6;</span><span style="font-size:13px;font-weight:600">Mist twice daily</span><span style="font-size:12px;color:var(--muted)"> — dechlorinated water, keep humidity &gt;80%</span>';
    } else if (elapsed < 45) {
      cur_step = 2; color = '#e8a838'; phase_lbl = 'Flood the tank';
      phase_desc = 'Plants are established. Fill the tank slowly over 1-2 days using dechlorinated water — do not rush or pour directly onto the plants. Start the filter once the water level is over the intake. Some plants will shed their emersed-form leaves and grow new submersed leaves — this is completely normal. Do not add fish yet.';
      tip = '<span style="font-size:14px">&#x26A0;&#xFE0F;</span><span style="font-size:13px">Fill slowly — avoid disturbing the substrate. Leaf shedding is normal during transition.</span>';
    } else {
      cur_step = 3; color = '#9b59b6'; phase_lbl = 'Nitrogen cycling';
      phase_desc = 'Tank is flooded. Now run a standard nitrogen cycle before adding fish: add an ammonia source, test NH3, NO2, and NO3 every 2-3 days, and wait for both ammonia and nitrite to drop to 0 with nitrate building up. This typically takes 4-8 weeks. The cycle tracker below will guide you through.';
      tip = '<span style="font-size:14px">&#x1F9EA;</span><span style="font-size:13px">Cycling now — check the Nitrogen Cycle Tracker below for daily guidance.</span>';
    }

    var h = '<div class="card" style="border-left:4px solid ' + color + '">';
    h += '<div class="ctitle">Dry Start Tracker <span class="pill" style="background:' + color + ';color:#fff;font-size:12px">' + phase_lbl + '</span></div>';
    h += '<div class="bl-bar"><div class="bl-fill" style="width:' + pct + '%;background:' + color + '"></div></div>';
    h += '<div style="display:flex;justify-content:space-between;font-size:10px;color:var(--muted);margin:3px 0 8px">';
    steps.forEach(function(s, i) {
      var cur = i === cur_step, done = i < cur_step;
      h += '<span style="' + (cur ? 'color:'+color+';font-weight:700' : done ? 'color:var(--ok)' : '') + '">' + s + '</span>';
    });
    h += '</div>';
    h += '<p style="font-size:13px;line-height:1.5">' + esc(phase_desc) + '</p>';
    if (tip) {
      h += '<div style="display:flex;align-items:center;gap:8px;margin-top:8px;background:#e8f4fd;border-left:3px solid ' + color + ';padding:8px 10px;border-radius:0 6px 6px 0">' + tip + '</div>';
    }
    h += '<p style="font-size:12px;color:var(--muted);margin-top:8px;background:#f5f8fb;padding:8px 10px;border-radius:6px">' +
         '<strong>Timeline:</strong> 6 weeks emersed → flood over 1-2 days → 4-8 weeks nitrogen cycle → add fish. ' +
         'Total: ~12-14 weeks. Plants have very strong roots by the time fish arrive.</p>';
    h += '<div style="margin-top:8px;display:flex;gap:8px;flex-wrap:wrap;align-items:center">';
    h += '<button class="btn bg bs" onclick="mark_startup_done()">Mark dry start complete (flooded + cycled)</button>';
    h += '<div style="display:flex;align-items:center;gap:6px;font-size:12px;color:var(--muted)">Started: <input type="date" value="' + start_d + '" style="font-size:12px;padding:2px 6px;border-radius:4px;border:1px solid #ccc" onchange="save_startup_date(this.value)"></div>';
    h += '</div></div>';
    return h;
  }

  return '';
}

// Method picker shown when startup_method not yet set (called from r_setup_card area)
function r_startup_picker(tid) {
  var d = ld();
  var tank = d.tanks.find(function(t){ return t.id === tid; }); if (!tank) return '';
  var age = Math.floor((Date.now() - new Date(tank.setup_date + 'T00:00:00').getTime()) / 86400000);
  if (age > 60 || tank.cycled || tank.startup_method || tank.startup_done) return '';
  var salt = is_salt(tid);
  var h = '<div class="card" style="border-left:4px solid #4db8d4">';
  h += '<div class="ctitle">Choose Your Startup Method</div>';
  h += '<p style="font-size:13px;line-height:1.5;margin-bottom:10px">How do you plan to start this aquarium? Each method has different steps to track. You can change this at any time.</p>';
  h += '<div style="display:flex;flex-direction:column;gap:8px">';
  if (salt) {
    h += '<button class="btn bg" style="text-align:left;padding:10px 14px" data-sm="standard" onclick="save_startup_method(this.dataset.sm)">' +
         '<strong>Fishless Cycling</strong><br><span style="font-size:12px;color:var(--muted)">Add ammonia source, cycle without fish. Safest and most controllable method for saltwater.</span></button>';
    h += '<button class="btn bg" style="text-align:left;padding:10px 14px" data-sm="live_rock" onclick="save_startup_method(this.dataset.sm)">' +
         '<strong>Live Rock Cycling</strong><br><span style="font-size:12px;color:var(--muted)">Seed beneficial bacteria with cured live rock. Slower but introduces natural diversity.</span></button>';
    h += '<button class="btn bg" style="text-align:left;padding:10px 14px" data-sm="bacteria_supp" onclick="save_startup_method(this.dataset.sm)">' +
         '<strong>Bacteria Supplement</strong><br><span style="font-size:12px;color:var(--muted)">Use bottled nitrifying bacteria (Dr. Tim One &amp; Only, Microbacter7). Fastest method — often 2 weeks.</span></button>';
  } else {
  h += '<button class="btn bg" style="text-align:left;padding:10px 14px" data-sm="standard" onclick="save_startup_method(this.dataset.sm)">' +
       '<strong>Standard — Nitrogen Cycle only</strong><br><span style="font-size:12px;color:var(--muted)">Fill with water, add an ammonia source and cycle. Most common approach.</span></button>';
  h += '<button class="btn bg" style="text-align:left;padding:10px 14px" data-sm="dark" onclick="save_startup_method(this.dataset.sm)">' +
       '<strong>Dark Start Method</strong><br><span style="font-size:12px;color:var(--muted)">Run the tank in complete darkness for 3-4 weeks before introducing light. Best for preventing early algae outbreaks in planted tanks.</span></button>';
  h += '<button class="btn bg" style="text-align:left;padding:10px 14px" data-sm="dry" onclick="save_startup_method(this.dataset.sm)">' +
       '<strong>Dry Start Method</strong><br><span style="font-size:12px;color:var(--muted)">Grow plants emersed (out of water) for 4-6 weeks before flooding. Gives plants a strong root system before any fish are added.</span></button>';
  }
  h += '</div></div>';
  return h;
}

function r_cycle_card(tid) {
  var d = ld();
  var tank = d.tanks.find(function(t){ return t.id === tid; }); if (!tank) return '';
  if (tank.cycled) return '';
  // Hide cycle card while dark start or dry start (pre-flood) is still in progress
  if (!tank.startup_done) {
    if (tank.startup_method === 'dark') return ''; // cycling happens inside dark start card
    if (tank.startup_method === 'dry') {
      // During dry start, suppress cycle card until flooding phase (day 45+)
      var su_start = tank.startup_date || tank.setup_date;
      var su_elapsed = Math.max(0, Math.floor((Date.now() - new Date(su_start + 'T00:00:00').getTime()) / 86400000));
      if (su_elapsed < 45) return '';
    }
  }
  var chk = tank.setup_chk || {};
  var startup_method = tank.startup_method || '';
  // Dark/dry start are always fishless with soil-based ammonia — exclude fish-in option
  var is_soil_start = startup_method === 'dark' || startup_method === 'dry';
  var is_fish_in = !is_soil_start && d.stock.filter(function(s){ return s.tank_id === tid; }).length > 0;
  var cm = chk.cycle_method || (is_fish_in ? 'fish_in' : '');
  var age = Math.floor((Date.now() - new Date(tank.setup_date + 'T00:00:00').getTime()) / 86400000);
  var cyc = cycle_status(tid);
  if (cyc.phase === 4) {
    var d2 = ld();
    d2.tanks = d2.tanks.map(function(t){ return t.id === tid ? Object.assign({}, t, {cycled:true}) : t; });
    sv(d2);
  }
  if (age > 180 && cyc.phase === 4) return '';
  var steps = ['Pre-cycle', 'NH3 spike', 'NO2 spike', 'NO2 falling', 'Cycled'];
  var h = '<div class="card" style="border-left:4px solid ' + cyc.color + '">';
  h += '<div class="ctitle">Nitrogen Cycle Tracker' +
       '<span class="pill" style="background:' + cyc.color + ';color:#fff;font-size:12px">' + cyc.label + '</span></div>';
  h += '<div class="bl-bar"><div class="bl-fill" style="width:' + cyc.pct + '%;background:' + cyc.color + '"></div></div>';
  h += '<div style="display:flex;justify-content:space-between;font-size:10px;color:var(--muted);margin:3px 0 8px">';
  steps.forEach(function(s, i) {
    var cur = i === cyc.phase, done = i < cyc.phase;
    h += '<span style="' + (cur ? 'color:'+cyc.color+';font-weight:700' : done ? 'color:var(--ok)' : '') + '">' + s + '</span>';
  });
  h += '</div>';
  h += '<p style="font-size:13px;line-height:1.5">' + esc(cyc.desc) + '</p>';
  // Parameter warnings based on cycle type and latest readings
  if (cyc.phase > 0 && cyc.phase < 4) {
    var wentries = get_water(tid);
    var wlast = wentries.length ? wentries[wentries.length - 1] : null;
    var wnh3 = wlast ? wlast.ammonia : null;
    var wno2 = wlast ? wlast.nitrite : null;
    // Dry/dark start always uses active substrate — fix the method, skip the selector
    if (is_soil_start) cm = 'substrate';
    var cycle_lbl = cm === 'fish_in' ? 'Fish-in cycle' : cm === 'substrate' ? 'Fishless — active substrate' : cm === 'ammonia' ? 'Fishless — pure ammonia' : cm === 'food' ? 'Fishless — fish food' : cm === 'media' ? 'Fishless — established media' : 'Not set';
    var pref = get_pref();
    var wc_vol = function(pct) {
      var v = pref.vol === 'L' ? tank.liters : tank.gallons;
      var u = pref.vol === 'L' ? 'L' : 'gal';
      return '~' + Math.round(v * pct) + u;
    };
    if (!is_soil_start) {
      h += '<div style="margin:6px 0 8px;display:flex;align-items:center;gap:8px;flex-wrap:wrap">' +
           '<label style="font-size:12px;color:var(--muted)">Cycle method:</label>' +
           '<select style="font-size:12px;padding:2px 6px;border-radius:4px;border:1px solid #ccc" onchange="save_cycle_method(this.value)">' +
           '<option value=""'           + (cm===''           ? ' selected' : '') + '>Not specified</option>' +
           '<option value="fish_in"'    + (cm==='fish_in'    ? ' selected' : '') + '>Fish-in (fish are in the tank)</option>' +
           '<option value="ammonia"'    + (cm==='ammonia'    ? ' selected' : '') + '>Fishless — pure ammonia</option>' +
           '<option value="food"'       + (cm==='food'       ? ' selected' : '') + '>Fishless — fish food / organic</option>' +
           '<option value="media"'      + (cm==='media'      ? ' selected' : '') + '>Fishless — established filter media</option>' +
           '</select></div>';
    }
    var cwarns = [];
    if (cm === 'fish_in' || (cm === '' && is_fish_in)) {
      // Fish-in: keep NH3 and NO2 below toxic levels at all times
      if (wnh3 !== null && wnh3 > 2)       cwarns.push({level:'danger', msg:'Ammonia is ' + wnh3 + ' ppm — critical. Do a 30-50% water change (' + wc_vol(0.4) + ') now and dose Seachem Prime to detoxify.'});
      else if (wnh3 !== null && wnh3 > 0.5) cwarns.push({level:'warn',   msg:'Ammonia is ' + wnh3 + ' ppm — harmful to fish. Do a 25% water change (' + wc_vol(0.25) + ') and dose Seachem Prime daily.'});
      if (wno2 !== null && wno2 > 1)        cwarns.push({level:'danger', msg:'Nitrite is ' + wno2 + ' ppm — critically toxic. Do a 30-50% water change (' + wc_vol(0.4) + ') immediately and dose Seachem Prime.'});
      else if (wno2 !== null && wno2 > 0.5) cwarns.push({level:'warn',   msg:'Nitrite is ' + wno2 + ' ppm — toxic to fish. Do a 25% water change (' + wc_vol(0.25) + ') and dose Seachem Prime.'});
    } else if (cm === 'substrate') {
      // Active substrate releases ammonia naturally — just monitor, no dosing needed
      if (wnh3 !== null && wnh3 < 1) cwarns.push({level:'warn', msg:'Ammonia is ' + wnh3 + ' ppm — still building up from the substrate. Normal in early weeks. No action needed.'});
      if (wnh3 !== null && wnh3 > 6) cwarns.push({level:'warn', msg:'Ammonia is ' + wnh3 + ' ppm — very high from substrate. Do a 20% water change to dilute slightly, then monitor.'});
    } else if (cm === 'ammonia') {
      if (wnh3 !== null && wnh3 < 1 && cyc.phase === 1) cwarns.push({level:'warn', msg:'Ammonia is only ' + wnh3 + ' ppm — too low to seed bacteria. Dose pure ammonia to reach 2-4 ppm.'});
      if (wnh3 !== null && wnh3 > 5) cwarns.push({level:'warn', msg:'Ammonia is ' + wnh3 + ' ppm — above 5 ppm may inhibit bacteria. Add fresh water to dilute down to 2-4 ppm.'});
    } else if (cm === 'food') {
      if (wnh3 !== null && wnh3 > 4) cwarns.push({level:'warn', msg:'Ammonia is ' + wnh3 + ' ppm — likely too much food decomposing. Remove visible food debris and reduce the amount added.'});
    } else if (cm === 'media') {
      if (wnh3 !== null && wnh3 > 2) cwarns.push({level:'warn', msg:'Ammonia is ' + wnh3 + ' ppm — the seeded bacteria need a food source. Add a small pinch of fish food daily to keep them active.'});
    } else {
      // No method selected — generic fallback
      if (wnh3 !== null && wnh3 < 1 && cyc.phase === 1) cwarns.push({level:'warn', msg:'Ammonia is only ' + wnh3 + ' ppm. If using pure ammonia, dose to 2-4 ppm. If using fish food, add a little more.'});
      if (wnh3 !== null && wnh3 > 5) cwarns.push({level:'warn', msg:'Ammonia is ' + wnh3 + ' ppm — very high. Above 5 ppm may slow bacterial growth. Select your cycle method above for specific guidance.'});
    }
    cwarns.forEach(function(w) {
      var bg = w.level === 'danger' ? '#fdecea' : '#fef3d5';
      var bc = w.level === 'danger' ? 'var(--danger)' : 'var(--warn)';
      var ic = w.level === 'danger' ? '&#x1F6A8;' : '&#x26A0;&#xFE0F;';
      h += '<div style="display:flex;align-items:flex-start;gap:8px;margin-top:6px;background:' + bg + ';border-left:3px solid ' + bc + ';padding:8px 10px;border-radius:0 6px 6px 0">' +
           '<span style="font-size:14px">' + ic + '</span><span style="font-size:12px">' + w.msg + '</span></div>';
    });
    if (!cwarns.length && wlast) {
      var ok_parts = [];
      if (wnh3 !== null) ok_parts.push('NH3: ' + wnh3 + ' ppm');
      if (wno2 !== null) ok_parts.push('NO2: ' + wno2 + ' ppm');
      if (ok_parts.length) h += '<div style="font-size:12px;color:var(--ok);margin-top:6px">&#x2713; Current readings within safe range for a ' + cycle_lbl.toLowerCase() + ' — ' + ok_parts.join(', ') + '</div>';
    }
  }
  if (cyc.phase < 4) {
    if (cyc.test_freq) {
      h += '<div style="display:flex;align-items:center;gap:8px;margin-top:8px;background:#e8f4fd;border-left:3px solid #4db8d4;padding:8px 10px;border-radius:0 6px 6px 0">' +
           '<span style="font-size:16px">&#x1F9EA;</span>' +
           '<span style="font-size:13px;font-weight:600">Test every ' + cyc.test_freq + ' days</span>' +
           '<span style="font-size:12px;color:var(--muted)">— test NH3, NO2, NO3 and pH</span>' +
           '</div>';
    }
    var tl_map = {
      fish_in:   '4-8 weeks. Keep NH3 below 0.5 ppm and NO2 below 0.5 ppm at all times — do partial water changes and dose Seachem Prime whenever readings rise.',
      substrate: '4-8 weeks. Active substrate (e.g. ADA Amazonia) releases ammonia naturally — no dosing needed. Test every 2-3 days and wait for NH3 and NO2 to both reach 0 ppm. Do a 30-50% water change before adding fish.',
      ammonia:   '3-6 weeks. Re-dose ammonia to 2-4 ppm each time it drops to 0. Cycle is complete when both NH3 and NO2 drop to 0 within 24 hours of dosing.',
      food:      '4-8 weeks. Add a small pinch of food every 2-3 days. Remove any uneaten food to avoid over-dosing ammonia. Do not add fish until NH3 and NO2 both read 0 ppm.',
      media:     '1-2 weeks with established media — bacteria are already present and just need to multiply. Test daily. Do not add fish until NH3 and NO2 both read 0 ppm.'
    };
    var tl_txt = tl_map[cm] || '4-6 weeks total. Do not add fish until NH3 and NO2 both read 0 ppm.';
    h += '<p style="font-size:12px;color:var(--muted);margin-top:6px;background:#f5f8fb;padding:8px 10px;border-radius:6px"><strong>Typical timeline:</strong> ' + tl_txt + '</p>';
    h += '<div style="margin-top:8px"><button class="btn bg bs" onclick="mark_cycled(at())">Mark as Cycled Manually</button></div>';
  } else {
    h += '<div style="display:flex;align-items:flex-start;gap:8px;margin-top:8px;background:#eaf8f1;border-left:3px solid var(--ok);padding:10px 12px;border-radius:0 6px 6px 0">' +
         '<span style="font-size:18px">&#x1F4A7;</span>' +
         '<div><div style="font-size:13px;font-weight:600;color:var(--ok)">Do a 30-50% water change now</div>' +
         '<div style="font-size:12px;color:#555;margin-top:2px">Nitrates have built up during the cycle. Flush them out before adding your first fish. Treat the new water with dechlorinator first.</div></div>' +
         '</div>';
    h += '<div style="margin-top:10px;text-align:right"><button class="btn bp bs" onclick="mark_cycled(at())">Done &mdash; hide this</button></div>';
  }
  h += '</div>';
  return h;
}

// ===== SETUP CHECKLIST CARD =====
function r_setup_card(tid) {
  var d = ld();
  var tank = d.tanks.find(function(t){ return t.id === tid; }); if (!tank) return '';
  if (tank.setup_dismissed) return '';
  var age = Math.floor((Date.now() - new Date(tank.setup_date + 'T00:00:00').getTime()) / 86400000);
  if (age > 90) return '';
  var chk = tank.setup_chk || {};
  var salt = is_salt(tid);
  var has_filter  = d.equip.some(function(e){ return e.tank_id === tid && e.type === 'Filter'; });
  var has_heater  = d.equip.some(function(e){ return e.tank_id === tid && e.type === 'Heater'; });
  var has_co2     = d.equip.some(function(e){ return e.tank_id === tid && e.type === 'CO2 System'; });
  var has_skimmer = d.equip.some(function(e){ return e.tank_id === tid && e.type === 'Protein Skimmer'; });
  var has_test    = d.water.some(function(w){ return w.tank_id === tid; });
  var cyc = cycle_status(tid);
  var cycle_started = chk.cycle_src || (cyc.phase >= 1);
  var stock_in_tank = d.stock.filter(function(s){ return s.tank_id === tid; });
  var needs_heater;
  if (tank.room_tmin != null) {
    // Room temp known: heater needed only if room min is below any fish's minimum temp
    needs_heater = stock_in_tank.length === 0
      ? tank.room_tmin < 72
      : stock_in_tank.some(function(s){ var sp = get_sp(d, tid)[s.species_id]; return sp && tank.room_tmin < sp.tmin; });
  } else if (stock_in_tank.length > 0) {
    // Room temp unknown but fish present: heater needed if any fish requires warm water
    needs_heater = stock_in_tank.some(function(s){ var sp = get_sp(d, tid)[s.species_id]; return sp && sp.tmin >= 70; });
  } else {
    // No fish, no room temp — can't determine yet, skip the heater item
    needs_heater = false;
  }
  var heater_label = tank.room_tmin != null
    ? 'Heater installed — room min (' + d_t(tank.room_tmin) + t_lbl() + ') is below some fish requirements'
    : 'Heater installed and set to target temperature';
  // CO2 only needed when the tank contains plants that require it.
  var plants_in_tank = d.plants.filter(function(p){ return p.tank_id === tid; });
  var needs_co2 = plants_in_tank.some(function(p){ return _pl[p.plant_id] && _pl[p.plant_id].co2; });
  var method = tank.startup_method || 'standard';
  var items;

  if (salt) {
    items = [
      {key:'rodi',      auto:false, done:chk.rodi||false,       label:'RODI or RO water sourced (never use tap water directly)'},
      {key:'saltmix',   auto:false, done:chk.saltmix||false,    label:'Salt mix purchased (Instant Ocean, Red Sea Coral Pro, etc.)'},
      {key:'refracto',  auto:false, done:chk.refracto||false,   label:'Refractometer or digital salinity meter purchased and calibrated'},
      {key:'_filter',   auto:true,  done:has_filter,             label:'Filter or sump installed and running'},
      {key:'_skimmer',  auto:true,  done:has_skimmer,            label:'Protein skimmer installed'},
      needs_heater && {key:'_heater', auto:true, done:has_heater, label:heater_label},
      {key:'_tested',   auto:true,  done:has_test,               label:'First water test logged (salinity, NH3, NO2, NO3)'},
      {key:'cycle_src', auto:false, done:cycle_started,          label:'Ammonia source added to start the nitrogen cycle'},
      {key:'_cycled',   auto:true,  done:cyc.phase===4||tank.cycled||false, label:'Tank fully cycled — NH3 and NO2 both at 0 ppm'},
      (cyc.phase===4||tank.cycled) && {key:'post_wc', auto:false, done:chk.post_wc||false, label:'25-30% water change done — flush nitrates before adding first livestock'}
    ].filter(Boolean);

  } else if (method === 'dark') {
    items = [
      {key:'rinsed',      auto:false, done:chk.rinsed||false,      label:'Tank, substrate, and decorations rinsed with no soap'},
      {key:'dechlo',      auto:false, done:chk.dechlo||false,      label:'Water dechlorinator purchased (Prime, Stress Coat, etc.)'},
      {key:'_filter',     auto:true,  done:has_filter,              label:'Filter installed and running'},
      needs_heater && {key:'_heater', auto:true, done:has_heater,   label:heater_label},
      {key:'lights_off',  auto:false, done:chk.lights_off||false,  label:'All lights turned off — tank in complete darkness'},
      {key:'covered',     auto:false, done:chk.covered||false,     label:'Tank covered or positioned away from natural light'},
      {key:'cycle_src',   auto:false, done:cycle_started,          label:'Ammonia source added for dark cycling (ammonia, fish food, or fish)'},
      {key:'_tested',     auto:true,  done:has_test,               label:'First water test logged (test in the dark with a torch)'},
      {key:'_cycled',     auto:true,  done:cyc.phase===4||tank.cycled||false, label:'Tank fully cycled — NH3 and NO2 both at 0 ppm'},
      (cyc.phase===4||tank.cycled) && {key:'post_wc', auto:false, done:chk.post_wc||false, label:'30-50% water change done after cycling — flush nitrates before adding fish'}
    ].filter(Boolean);

  } else if (method === 'dry') {
    var su_start = tank.startup_date || tank.setup_date;
    var su_elapsed = Math.max(0, Math.floor((Date.now() - new Date(su_start + 'T00:00:00').getTime()) / 86400000));
    var flooded = su_elapsed >= 42 || tank.startup_done;
    if (!flooded) {
      // Pre-flood checklist
      items = [
        {key:'substrate',   auto:false, done:chk.substrate||false,  label:'Substrate prepared and moistened (no standing water)'},
        {key:'planted',     auto:false, done:chk.planted||false,    label:'Plants planted with roots in contact with substrate'},
        {key:'sealed',      auto:false, done:chk.sealed||false,     label:'Tank top sealed with cling wrap or glass lid (humidity >80%)'},
        needs_co2 && {key:'_co2', auto:true, done:false,            label:'CO2 off — plants absorb CO2 from air during emersed phase'},
        {key:'lights_dry',  auto:false, done:chk.lights_dry||false, label:'Lights set to 10-12 hours/day for emersed growth'}
      ].filter(Boolean);
    } else {
      // Post-flood checklist
      items = [
        {key:'flooded',     auto:false, done:chk.flooded||false,    label:'Tank flooded slowly with dechlorinated water (over 1-2 days)'},
        {key:'dechlo',      auto:false, done:chk.dechlo||false,     label:'Water dechlorinator purchased (Prime, Stress Coat, etc.)'},
        {key:'_filter',     auto:true,  done:has_filter,            label:'Filter installed and running'},
        needs_heater && {key:'_heater', auto:true, done:has_heater, label:heater_label},
        needs_co2    && {key:'_co2',    auto:true, done:has_co2,    label:'CO2 system installed and running (required by your plants)'},
        {key:'cycle_src',   auto:false, done:cycle_started,        label:'Ammonia source added to start the nitrogen cycle'},
        {key:'_tested',     auto:true,  done:has_test,             label:'First water test logged'},
        {key:'_cycled',     auto:true,  done:cyc.phase===4||tank.cycled||false, label:'Tank fully cycled — NH3 and NO2 both at 0 ppm'},
        (cyc.phase===4||tank.cycled) && {key:'post_wc', auto:false, done:chk.post_wc||false, label:'30-50% water change done — flush nitrates before adding fish'}
      ].filter(Boolean);
    }

  } else {
    // Standard / default
    items = [
      {key:'rinsed',    auto:false, done:chk.rinsed||false,  label:'Tank, gravel, and decorations rinsed with no soap'},
      {key:'dechlo',    auto:false, done:chk.dechlo||false,  label:'Water dechlorinator purchased (Prime, Stress Coat, etc.)'},
      {key:'_filter',   auto:true,  done:has_filter,          label:'Filter installed and running'},
      needs_heater && {key:'_heater', auto:true, done:has_heater, label:heater_label},
      needs_co2    && {key:'_co2',    auto:true, done:has_co2,    label:'CO2 system installed and running (required by your plants)'},
      {key:'_tested',   auto:true,  done:has_test,            label:'First water test logged'},
      {key:'cycle_src', auto:false, done:cycle_started,       label:'Ammonia source added to start the cycle'},
      {key:'_cycled',   auto:true,  done:cyc.phase===4||tank.cycled||false, label:'Tank fully cycled — safe to add fish'},
      (cyc.phase===4 || tank.cycled) && {key:'post_wc', auto:false, done:chk.post_wc||false, label:'30-50% water change done — flush accumulated nitrates before adding first fish'}
    ].filter(Boolean);
  }
  var done_count = items.filter(function(i){ return i.done; }).length;
  var color = done_count === items.length ? 'var(--ok)' : 'var(--surf)';
  var h = '<div class="card" style="border-left:4px solid ' + color + '">';
  h += '<div class="ctitle">New Tank Setup Checklist <span style="font-weight:400;font-size:12px;color:var(--muted)">(' + done_count + '/' + items.length + ')</span>' +
       '<button class="btn bg bs" onclick="dismiss_setup(at())">Dismiss</button></div>';
  items.forEach(function(item) {
    var style = item.done ? 'text-decoration:line-through;color:var(--muted)' : '';
    var icon = item.done ? '<span style="color:var(--ok);font-size:15px">&#x2713;</span>' : '<span style="color:#ccc;font-size:15px">&#x25CB;</span>';
    if (item.auto) {
      h += '<div style="display:flex;align-items:center;gap:8px;padding:4px 0;font-size:13px">' +
           icon + '<span style="' + style + '">' + esc(item.label) + '</span>' +
           '<span style="font-size:10px;color:var(--muted)">(auto)</span></div>';
    } else {
      h += '<div style="display:flex;align-items:center;gap:8px;padding:4px 0;font-size:13px">' +
           '<input type="checkbox" ' + (item.done ? 'checked' : '') + ' data-key="' + item.key + '" onchange="upd_checklist(at(),this.dataset.key,this.checked)" style="width:auto;cursor:pointer">' +
           '<label style="cursor:pointer;' + style + '">' + esc(item.label) + '</label></div>';
    }
  });
  h += '</div>';
  return h;
}

// ===== TANK SELECTOR =====
function upd_tank_badge() {
  var badge = document.getElementById('tank_type_badge');
  if (!badge) return;
  var tid = at();
  if (!tid) { badge.innerHTML = ''; return; }
  var d = ld(), tank = d.tanks.find(function(t){ return t.id === tid; });
  if (!tank) { badge.innerHTML = ''; return; }
  var salt = (tank.tank_type || 'fresh') === 'salt';
  if (!salt) {
    badge.innerHTML = '<span style="background:#14b8a6;color:#fff;font-size:10px;font-weight:700;padding:2px 7px;border-radius:10px">Fresh</span>';
  } else {
    var sub = tank.salt_subtype === 'reef' ? 'Reef' : 'FOWLR';
    var sub_col = tank.salt_subtype === 'reef' ? '#8b5cf6' : '#64748b';
    badge.innerHTML = '<span style="background:#0ea5e9;color:#fff;font-size:10px;font-weight:700;padding:2px 7px;border-radius:10px">Salt</span> ' +
                      '<span style="background:' + sub_col + ';color:#fff;font-size:10px;font-weight:700;padding:2px 7px;border-radius:10px">' + sub + '</span>';
  }
}
function build_sel() {
  var d = ld(), sel = document.getElementById('t_sel'), cur = at();
  sel.innerHTML = '';
  if (!d.tanks.length) { sel.innerHTML = '<option value="">No tanks yet</option>'; upd_tank_badge(); return; }
  d.tanks.forEach(function(t) {
    var o = document.createElement('option');
    var label = (t.preview ? '[Preview] ' : '') + t.name + ' (' + d_v(t.gallons) + ' ' + v_lbl() + ')';
    o.value = t.id; o.textContent = label;
    if (t.id === cur) o.selected = true;
    sel.appendChild(o);
  });
  upd_tank_badge();
}

// ===== TAB SWITCHER =====
function switch_tab(t) {
  document.querySelectorAll('.tab').forEach(function(b){ b.classList.remove('on'); });
  document.querySelectorAll('.panel').forEach(function(p){ p.classList.remove('on'); });
  document.querySelectorAll('.tab').forEach(function(b){ if (b.dataset.t === t) b.classList.add('on'); });
  cur_tab = t;
  document.getElementById('p-' + cur_tab).classList.add('on');
  render_tab();
}

// ===== GLOSSARY =====
var GLOSSARY = {
  ammonia:      {term:'Ammonia (TAN)',              def:'Total Ammonia Nitrogen — the combined reading of ionized (NH4+) and un-ionized (NH3) ammonia in your water.',  why:'Any detectable ammonia in a cycled tank signals a problem: dead fish, overfeeding, or filter failure. Act fast.',                                        range:'0 ppm in a cycled tank'},
  bioload:      {term:'Bioload',                    def:'The total waste load produced by all living things in your tank. Fish, shrimp, and invertebrates add to it; live plants reduce it.',                                                                     why:'High bioload makes your filter work harder. When it exceeds filter capacity, ammonia builds up and fish get sick.',                                   range:null},
  bps:          {term:'BPS (Bubbles Per Second)',   def:'A way to measure CO2 injection rate using a bubble counter. Helps maintain a consistent CO2 dose in planted tanks.',                                                                                    why:'Different tanks need different BPS depending on volume, plant density, and KH. Aim for your target CO2 level, not a specific BPS.',                range:null},
  co2:          {term:'CO2 (Carbon Dioxide)',       def:'Added to planted freshwater tanks to accelerate plant growth. Plants absorb CO2 and produce oxygen during the day.',                                                                                     why:'CO2 lowers pH. Too much can suffocate fish; too little limits plant growth. The balance depends on your KH and target pH.',                          range:'15-30 ppm for planted tanks'},
  cycling:      {term:'Nitrogen Cycle',             def:'The biological process where bacteria convert toxic ammonia (from fish waste) into nitrite, then into less-harmful nitrate.',                                                                            why:'A fully cycled tank has established bacteria in the filter. Without cycling, ammonia spikes kill fish quickly.',                                       range:null},
  gh:           {term:'GH (General Hardness)',      def:'Total dissolved calcium and magnesium in the water. Reflects overall mineral content.',                                                                                                                  why:'Fish and invertebrates need minerals for healthy bones, shells, and cell function. Too low or too high GH stresses sensitive species.',               range:'4-12 dGH for most community fish'},
  health_score: {term:'Health Score',               def:'A combined score out of 100 reflecting your tank&rsquo;s overall condition based on water quality, stocking, and task completion.',                                                                          why:'A quick snapshot — not a replacement for regular testing. Use it to spot trends and catch problems early.',                                           range:'90-100 Excellent, 75-89 Good, 55-74 Fair, below 55 Needs attention'},
  kh:           {term:'KH (Carbonate Hardness)',    def:'A measure of the water&rsquo;s buffering capacity — how well it resists changes in pH.',                                                                                                                      why:'Low KH means pH can crash overnight, especially in planted tanks with CO2. Keep it in range to protect fish from sudden pH swings.',                 range:'3-8 dKH freshwater, 8-11 dKH saltwater'},
  nitrate:      {term:'Nitrate (NO3)',              def:'The end product of the nitrogen cycle. Much less toxic than ammonia or nitrite, but harmful in large amounts.',                                                                                          why:'Nitrate accumulates between water changes. Regular partial water changes are the simplest way to keep it low.',                                        range:'Below 20 ppm freshwater, below 5 ppm reef'},
  nitrite:      {term:'Nitrite (NO2)',              def:'A toxic intermediate in the nitrogen cycle, produced when bacteria break down ammonia. Should be zero in a cycled tank.',                                                                               why:'Nitrite binds to red blood cells and prevents oxygen transport, causing fish to suffocate even in well-oxygenated water.',                             range:'0 ppm — any detectable amount is concerning'},
  ph:           {term:'pH',                         def:'A scale from 0-14 measuring how acidic or alkaline your water is. 7 is neutral; below 7 is acidic; above 7 is alkaline.',                                                                              why:'Each species has a preferred pH range. Sudden pH swings are more dangerous than a stable pH that is slightly off target.',                            range:'6.5-7.5 most freshwater fish, 8.1-8.4 marine'},
  salinity:     {term:'Salinity',                   def:'The concentration of dissolved salt in saltwater, measured in parts per thousand (ppt) or specific gravity (SG).',                                                                                      why:'Saltwater fish live in a narrow salinity range. Evaporation raises salinity — always top off with RODI water, never salt water.',                    range:'33-36 ppt (1.022-1.026 SG) marine fish'},
  space_score:  {term:'Space Score',                def:'A calculated measure of how much of your tank&rsquo;s swimming and territory space is used by your current livestock.',                                                                                       why:'Overcrowding causes stress, aggression, and poor water quality. This score factors in species size, territory needs, and tank layout.',               range:'Below 80% healthy, 80-100% crowded, above 100% overstocked'},
  tds:          {term:'TDS (Total Dissolved Solids)',def:'A measure of everything dissolved in your water: minerals, salts, and organic compounds, in ppm.',                                                                                                     why:'High TDS can indicate over-mineralisation or accumulating waste. Especially important for shrimp where precise mineral levels matter.',               range:'100-300 ppm general fish, 100-200 ppm shrimp'},
  uia:          {term:'UIA (Un-ionized Ammonia)',   def:'The toxic fraction of total ammonia. At higher pH and temperature, more ammonia exists in this dangerous form.',                                                                                        why:'Even if total ammonia (TAN) looks low, UIA can be lethal at high pH. The app calculates it automatically from your readings.',                        range:'Below 0.02 ppm safe, above 0.05 ppm toxic'}
};
function tt(key) {
  return '<button type="button" class="btn" onclick="show_tt(\\'' + key + '\\')" style="padding:0 5px;font-size:11px;border-radius:10px;min-width:18px;height:18px;line-height:1;vertical-align:middle;margin-left:2px;font-weight:700">?</button>';
}
function show_tt(key) {
  var g = GLOSSARY[key]; if (!g) return;
  var range_html = g.range ? '<div style="margin-top:8px;font-size:12px;background:#f0f8ff;border-radius:6px;padding:6px 10px"><strong>Typical range:</strong> ' + g.range + '</div>' : '';
  om('<div class="mtitle">' + g.term + '</div>' +
    '<div style="font-size:14px;margin-bottom:10px">' + g.def + '</div>' +
    '<div style="font-size:13px;color:var(--muted);border-top:1px solid #f0f4f8;padding-top:8px"><strong style="color:var(--deep)">Why it matters:</strong> ' + g.why + '</div>' +
    range_html +
    '<div class="mact"><button class="btn bp" onclick="cm()">Got it</button></div>');
}
function filter_glossary(val) {
  var rows = document.querySelectorAll('.gloss_row');
  var q = val.toLowerCase().trim();
  rows.forEach(function(r) {
    r.style.display = (!q || r.dataset.terms.indexOf(q) !== -1) ? '' : 'none';
  });
}

// ===== MULTI-TANK + QUICK ACTION HELPERS =====
function calc_hs_quick(tid, d) {
  var tank = d.tanks.find(function(t){ return t.id === tid; });
  if (!tank) return {score:0, color:'var(--muted)'};
  var tasks = (d.tasks || []).filter(function(x){ return x.tank_id === tid; });
  var overdue = tasks.filter(function(x){ return days_til(x.next_due) < 0; });
  var score = 100;
  score -= Math.min(20, overdue.length * 8);
  var cur_bl = calc_bioload(tid);
  var filter_mult = get_filter_mult(tid);
  var max_bl = Math.round(max_bioload(tank.gallons, calc_plant_score(tid), calc_substrate_liters(tid)) * filter_mult);
  var sp_score = calc_space_score(tid);
  var sp_cap = max_space(tank.gallons, calc_substrate_liters(tid), get_zone_mult(tid));
  var ratio = Math.max(max_bl > 0 ? cur_bl / max_bl : 0, sp_cap > 0 ? sp_score / sp_cap : 0);
  if (ratio > 1) score -= 20; else if (ratio > 0.8) score -= 10;
  score = Math.max(0, score);
  var color = score >= 80 ? 'var(--ok)' : score >= 55 ? 'var(--warn)' : 'var(--danger)';
  return {score:score, color:color};
}
function tank_overview_card_html(tk, d) {
  var is_qt = !!tk.is_qt;
  var hs = is_qt ? null : calc_hs_quick(tk.id, d);
  var tasks = (d.tasks || []).filter(function(x){ return x.tank_id === tk.id; });
  var overdue = tasks.filter(function(x){ return days_til(x.next_due) < 0; });
  var lr = last_r(tk.id);
  var last_f = last_feeding(tk.id);
  var type_icon = is_qt ? '&#x1F52C;' : ((tk.type === 'Saltwater' || tk.type === 'Reef') ? '&#x1F41F;' : '&#x1F33F;');
  var overdue_badge = overdue.length > 0
    ? '<span style="background:var(--danger);color:#fff;border-radius:10px;padding:1px 7px;font-size:11px;font-weight:700">' + overdue.length + ' overdue</span>'
    : '<span style="color:var(--ok);font-size:11px">&#x2714; On track</span>';
  var param_txt = lr ? 'Params: ' + lr.date : '<span style="color:var(--muted)">No readings</span>';
  var feed_txt = last_f ? 'Fed: ' + ts_ago(last_f.ts) : '<span style="color:var(--muted)">Never fed</span>';
  var bottom_line = '';
  if (is_qt) {
    var qt_fish = d.stock.filter(function(s){ return s.tank_id === tk.id && s.qt_start; });
    if (qt_fish.length) {
      var soonest = qt_fish.reduce(function(a, s) {
        var rem = Math.max(0, (s.qt_days||28) - day_diff(s.qt_start, today_str()));
        return rem < a.rem ? {rem:rem, name:s.display_name||s.species_id} : a;
      }, {rem:999, name:''});
      bottom_line = soonest.rem === 0
        ? '<span style="color:var(--ok);font-weight:700">&#x2714; ' + esc(soonest.name) + ' ready to move</span>'
        : '<span style="color:#9b59b6;font-size:11px">&#x1F52C; ' + soonest.rem + 'd until QT done</span>';
    } else {
      bottom_line = '<span style="color:var(--muted);font-size:11px">&#x1F52C; Quarantine Tank</span>';
    }
  } else {
    bottom_line = '<span style="font-size:11px;font-weight:700;color:' + hs.color + '">Health: ' + hs.score + '/100</span>';
  }
  var border_color = is_qt ? '#9b59b6' : (hs ? hs.color : '#ccd5de');
  return '<div onclick="sat(\\'' + tk.id + '\\');render_tab()" style="cursor:pointer;border:2px solid ' + border_color + ';border-radius:10px;padding:10px;background:#fff">' +
    '<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:4px">' +
    '<span style="font-size:14px;font-weight:700">' + type_icon + ' ' + esc(tk.name) + '</span>' +
    overdue_badge + '</div>' +
    '<div style="font-size:12px;color:var(--muted);margin-top:2px">' + param_txt + '</div>' +
    '<div style="font-size:12px;color:var(--muted)">' + feed_txt + '</div>' +
    '<div style="margin-top:4px">' + bottom_line + '</div>' +
    '</div>';
}

// ===== QUICK ACTION MODALS =====
function open_log_wc_modal() {
  var vol_unit = get_pref().vol === 'L' ? 'L' : 'gal';
  om('<div class="mtitle">&#x1F4A7; Log Water Change</div>' +
    '<div class="fg"><label style="font-size:12px;font-weight:600;display:block;margin-bottom:4px">Date</label>' +
    '<input type="date" id="lwc_date" value="' + today_str() + '" style="width:100%;box-sizing:border-box"></div>' +
    '<div class="fg"><label style="font-size:12px;font-weight:600;display:block;margin-bottom:4px">Volume changed (' + vol_unit + ') <span style="font-weight:400;color:var(--muted)">(optional)</span></label>' +
    '<input type="number" id="lwc_vol" min="0" step="0.1" placeholder="e.g. 15" style="width:100%;box-sizing:border-box"></div>' +
    '<div class="fg"><label style="font-size:12px;font-weight:600;display:block;margin-bottom:4px">Note <span style="font-weight:400;color:var(--muted)">(optional)</span></label>' +
    '<input type="text" id="lwc_note" placeholder="e.g. 20% change, used RO water" style="width:100%;box-sizing:border-box"></div>' +
    '<div class="mact"><button class="btn bg" onclick="cm()">Cancel</button>' +
    '<button class="btn bp" onclick="confirm_log_wc()">Save</button></div>');
}
function confirm_log_wc() {
  var d = ld();
  var date_el = document.getElementById('lwc_date');
  var vol_el  = document.getElementById('lwc_vol');
  var note_el = document.getElementById('lwc_note');
  var entry = {id:gid(), task_id:null, tank_id:at(),
    date:(date_el&&date_el.value)?date_el.value:today_str(),
    task_type:'Water Change', task_name:'Water Change',
    notes:(note_el&&note_el.value)?note_el.value:'',
    skipped:false,
    vol_changed:(vol_el&&vol_el.value)?parseFloat(vol_el.value):null};
  if (!d.maint_log) d.maint_log = [];
  d.maint_log.push(entry); sv(d); cm(); r_dash();
}
function open_log_note_modal() {
  om('<div class="mtitle">&#x1F4DD; Log Note</div>' +
    '<div class="fg"><label style="font-size:12px;font-weight:600;display:block;margin-bottom:4px">Date</label>' +
    '<input type="date" id="lnote_date" value="' + today_str() + '" style="width:100%;box-sizing:border-box"></div>' +
    '<div class="fg"><label style="font-size:12px;font-weight:600;display:block;margin-bottom:4px">Note</label>' +
    '<textarea id="lnote_text" rows="3" placeholder="e.g. Fish showing normal behaviour, added new decor" style="width:100%;box-sizing:border-box;resize:vertical"></textarea></div>' +
    '<div class="mact"><button class="btn bg" onclick="cm()">Cancel</button>' +
    '<button class="btn bp" onclick="confirm_log_note()">Save</button></div>');
  setTimeout(function(){ var el = document.getElementById(\'lnote_text\'); if (el) el.focus(); }, 50);
}
function confirm_log_note() {
  var d = ld();
  var date_el = document.getElementById('lnote_date');
  var text_el = document.getElementById('lnote_text');
  var txt = (text_el && text_el.value.trim()) ? text_el.value.trim() : '';
  if (!txt) return;
  var entry = {id:gid(), task_id:null, tank_id:at(),
    date:(date_el&&date_el.value)?date_el.value:today_str(),
    task_type:'Note', task_name:'Note', notes:txt, skipped:false};
  if (!d.maint_log) d.maint_log = [];
  d.maint_log.push(entry); sv(d); cm(); r_dash();
}

// ===== DASHBOARD =====
async function r_dash() {
  var tid = at(), d = ld(), el = document.getElementById('p-dash');
  var tank = d.tanks.find(function(t){ return t.id === tid; });
  if (!tank) { el.innerHTML = no_tank(); return; }
  var salt = is_salt(tid), reef = is_reef(tid);
  var has_therm = d.equip.some(function(e){ return e.tank_id === tid && e.type === 'Thermometer'; });
  var has_fish = d.stock.filter(function(s){ return s.tank_id === tid && !s.preview; }).length > 0;
  var cyc_dash = cycle_status(tid);
  var cycling_active = !tank.cycled && cyc_dash && cyc_dash.phase >= 1 && cyc_dash.phase < 4;
  var _dcomp = await api_get('/api/calc/dash?tid=' + tid);

  var tasks = d.tasks.filter(function(x){ return x.tank_id === tid; })
    .sort(function(a,b){ return days_til(a.next_due) - days_til(b.next_due); });
  var nt = tasks.length ? tasks[0] : null;
  var nt_txt = nt ? (esc(nt.name) + ' in ' + days_til(nt.next_due) + 'd') : 'None set';
  var lr = last_r(tid), rng = overlap(tid);
  var pl_count = d.plants.filter(function(x){ return x.tank_id === tid; }).length;
  var cur_bl = calc_bioload(tid);
  var filter_mult = get_filter_mult(tid);
  var max_bl = Math.round(max_bioload(tank.gallons, calc_plant_score(tid), calc_substrate_liters(tid)) * filter_mult);
  var bl_pct = max_bl > 0 ? Math.min(150, Math.round(cur_bl / max_bl * 100)) : 0;
  var bl_cls = bioload_cls(cur_bl, max_bl);
  var sub_lit = calc_substrate_liters(tid);
  var sp_score = calc_space_score(tid);
  var sp_cap = max_space(tank.gallons, sub_lit, get_zone_mult(tid));
  var sp_pct = Math.min(150, Math.round(sp_score / sp_cap * 100));
  var sp_cls = bioload_cls(sp_score, sp_cap);
  var worst_cls = (bl_cls === 'danger' || sp_cls === 'danger') ? 'danger' : (bl_cls === 'warn' || sp_cls === 'warn') ? 'warn' : 'ok';
  var bl_color = worst_cls === 'ok' ? 'var(--ok)' : worst_cls === 'warn' ? 'var(--warn)' : 'var(--danger)';
  var p_alerts = _dcomp ? _dcomp.alerts : [];
  var overdue = tasks.filter(function(x){ return days_til(x.next_due) < 0; });
  var due_today = tasks.filter(function(x){ return days_til(x.next_due) === 0; });
  // health score: 100 minus deductions
  var hs = 100;
  var hs_f = [];
  if (!lr) {
    hs -= 5; hs_f.push({l:'No water readings yet', c:'var(--muted)', p:-5});
  } else {
    var hs_dc = p_alerts.filter(function(a){ return a.level === 'danger'; }).length;
    var hs_wc = p_alerts.filter(function(a){ return a.level !== 'danger'; }).length;
    var hs_wp = Math.min(40, hs_dc * 15 + hs_wc * 8);
    if (hs_wp > 0) {
      var hs_params = p_alerts.map(function(a){ return a.param || ''; }).filter(function(p,i,arr){ return p && arr.indexOf(p) === i; });
      var hs_lbl = 'Water quality: ' + hs_params.join(', ');
      hs -= hs_wp; hs_f.push({l: hs_lbl, c: hs_dc ? 'var(--danger)' : 'var(--warn)', p: -hs_wp});
    }
  }
  if (max_bl > 0 || sp_cap > 0) {
    var hs_ratio = Math.max(max_bl > 0 ? cur_bl / max_bl : 0, sp_cap > 0 ? sp_score / sp_cap : 0);
    var hs_bp = hs_ratio > 1 ? 20 : hs_ratio > 0.8 ? 10 : hs_ratio > 0.6 ? 5 : 0;
    var hs_lbl = sp_score / sp_cap > cur_bl / max_bl ? 'Space ' + sp_pct + '% full' : 'Waste load ' + bl_pct + '% full';
    if (hs_bp > 0) { hs -= hs_bp; hs_f.push({l: hs_lbl, c: hs_ratio > 1 ? 'var(--danger)' : 'var(--warn)', p: -hs_bp}); }
  }
  var hs_op = Math.min(20, overdue.length * 8);
  if (hs_op > 0) { hs -= hs_op; hs_f.push({l:overdue.length+' overdue task'+(overdue.length>1?'s':''), c:'var(--danger)', p:-hs_op}); }
  if (cycling_active) { hs -= 10; hs_f.push({l:'Tank cycling in progress', c:'var(--muted)', p:-10}); }
  hs = Math.max(0, hs);
  var hs_grade = hs >= 90 ? 'A' : hs >= 75 ? 'B' : hs >= 55 ? 'C' : hs >= 40 ? 'D' : 'F';
  var hs_label = hs >= 90 ? 'Excellent' : hs >= 75 ? 'Good' : hs >= 55 ? 'Fair' : hs >= 40 ? 'Needs attention' : 'Poor';
  var hs_col   = hs >= 90 ? 'var(--ok)' : hs >= 75 ? '#5cb85c' : hs >= 55 ? 'var(--warn)' : hs >= 40 ? '#e07832' : 'var(--danger)';

  var h = '';

  // Multi-tank overview — only shown when user has more than one real tank
  var real_tanks = d.tanks.filter(function(t){ return !t.preview; });
  if (real_tanks.length > 1) {
    h += '<div class="card" style="margin-bottom:12px">' +
         '<div class="ctitle" style="margin-bottom:10px">&#x1F3A6; My Tanks</div>' +
         '<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px">';
    real_tanks.forEach(function(tk) { h += tank_overview_card_html(tk, d); });
    h += '</div></div>';
  }

  // Notification enable banner
  if ('Notification' in window && Notification.permission === 'default') {
    h += '<div style="display:flex;align-items:center;gap:10px;background:#eef6ff;border-left:4px solid var(--mid);padding:10px 14px;border-radius:0 8px 8px 0;margin-bottom:12px">' +
         '<span style="font-size:16px">&#x1F514;</span>' +
         '<span style="font-size:13px;flex:1">Get browser reminders when maintenance tasks are due.</span>' +
         '<button class="btn bp bs" onclick="req_notif()" style="white-space:nowrap;font-size:12px">Enable Notifications</button></div>';
  }

  // Today panel — overdue + due tasks with inline Mark Done
  var today_tasks = overdue.concat(due_today);
  if (today_tasks.length > 0) {
    h += '<div class="card" style="margin-bottom:12px"><div class="ctitle" style="margin-bottom:8px">&#x1F4CB; Today&rsquo;s Tasks</div>';
    today_tasks.forEach(function(task) {
      var dt = days_til(task.next_due);
      var badge = dt < 0
        ? '<span style="color:var(--danger);font-size:12px;font-weight:600">' + Math.abs(dt) + 'd overdue</span>'
        : '<span style="color:var(--warn);font-size:12px;font-weight:600">Due today</span>';
      h += '<div style="display:flex;align-items:center;justify-content:space-between;padding:8px 0;border-top:1px solid #f0f4f8">' +
           '<div><div style="font-size:14px;font-weight:500">' + esc(task.name) + '</div>' +
           '<div style="margin-top:2px">' + badge + '</div></div>' +
           '<button class="btn bp bs" data-id="' + task.id + '" onclick="mark_done_prompt(this.dataset.id)" style="white-space:nowrap">Done</button></div>';
    });
    h += '</div>';
  }

  // Quick Actions bar — always visible
  h += '<div class="card" style="margin-bottom:12px"><div class="ctitle" style="margin-bottom:8px">Quick Actions</div>' +
       '<div style="display:grid;grid-template-columns:repeat(3,1fr);gap:8px">' +
       '<button class="btn bg bs" onclick="switch_tab(\\'wlog\\')" style="display:flex;align-items:center;justify-content:center;gap:6px;padding:10px 8px;font-size:13px">&#x1F4CA; Log Parameters</button>' +
       '<button class="btn bg bs" onclick="open_log_wc_modal()" style="display:flex;align-items:center;justify-content:center;gap:6px;padding:10px 8px;font-size:13px">&#x1F4A7; Water Change</button>' +
       '<button class="btn bg bs" onclick="open_log_note_modal()" style="display:flex;align-items:center;justify-content:center;gap:6px;padding:10px 8px;font-size:13px">&#x1F4DD; Log Note</button>' +
       '</div></div>';

  // Setup checklist
  h += r_setup_card(tid);

  // Startup method picker (shown for new tanks before method is chosen)
  h += r_startup_picker(tid);

  // Startup method tracker (dark start / dry start)
  h += r_startup_card(tid);

  // Cycle tracker
  h += r_cycle_card(tid);

  // Parameter trend alerts
  if (p_alerts.length) {
    p_alerts.forEach(function(a) {
      h += '<div class="' + (a.level === 'danger' ? 'cwarn' : 'cinfo') + '" style="margin-bottom:10px;font-weight:400;font-size:13px">' +
           '<strong>' + (a.level === 'danger' ? '&#x1F6A8; Alert:' : '&#x26A0; Trend:') + '</strong> ' + esc(a.msg) + '</div>';
    });
  }

  h += '<div class="dgrid">';
  h += scard('Tank Size', d_v(tank.gallons) + ' ' + v_lbl(), get_pref().vol === 'L' ? tank.gallons + ' gal' : tank.liters + ' L');
  var age = Math.max(0, Math.floor((Date.now() - new Date(tank.setup_date + 'T00:00:00').getTime()) / 86400000));
  h += scard('Tank Age', age + ' days', 'since ' + tank.setup_date);
  h += scard('Livestock', d.stock.filter(function(x){return x.tank_id===tid;}).length + ' entries', pl_count + ' plant species');
  var sp_color = sp_cls === 'ok' ? 'var(--ok)' : sp_cls === 'warn' ? 'var(--warn)' : 'var(--danger)';
  var wst_color = bl_cls === 'ok' ? 'var(--ok)' : bl_cls === 'warn' ? 'var(--warn)' : 'var(--danger)';
  h += '<div class="scard"><div class="slbl">STOCKING</div>' +
       '<div style="font-size:12px;margin-top:2px">' +
       '<div style="display:flex;justify-content:space-between;margin-bottom:2px">' +
       '<span style="color:var(--muted)">Space ' + tt('space_score') + '</span>' +
       '<span style="font-weight:700;color:' + sp_color + '">' + sp_pct + '%</span></div>' +
       '<div style="height:5px;background:#e8edf2;border-radius:3px;margin-bottom:5px;overflow:hidden">' +
       '<div style="height:100%;width:' + Math.min(100,sp_pct) + '%;background:' + sp_color + ';border-radius:3px"></div></div>' +
       '<div style="display:flex;justify-content:space-between;margin-bottom:2px">' +
       '<span style="color:var(--muted)">Waste ' + tt('bioload') + '</span>' +
       '<span style="font-weight:700;color:' + wst_color + '">' + bl_pct + '%</span></div>' +
       '<div style="height:5px;background:#e8edf2;border-radius:3px;overflow:hidden">' +
       '<div style="height:100%;width:' + Math.min(100,bl_pct) + '%;background:' + wst_color + ';border-radius:3px"></div></div>' +
       '</div></div>';
  h += scard('Next Task', nt_txt, '');
  // Feeding card
  var last_f = last_feeding(tid), ft = feedings_today(tid);
  var fed_txt = last_f ? ts_ago(last_f.ts) : 'Never';
  var feed_sub = ft > 0 ? 'Today: ' + ft + 'x' + (ft > 2 ? ' &#x26A0; Overfeeding!' : '') : 'Not fed today';
  var feed_color = ft > 2 ? 'var(--danger)' : 'var(--deep)';
  if (has_fish) {
    h += '<div class="scard"><div class="slbl">LAST FED</div>' +
         '<div class="sval" style="font-size:16px;color:' + feed_color + '">' + fed_txt + '</div>' +
         '<div class="ssub">' + feed_sub + '</div>' +
         '<button class="btn bp bs" style="margin-top:8px;width:100%" onclick="open_feed_modal(at())">Log Feeding</button></div>';
  }
  h += '</div>';

  // Tank health score
  h += '<div class="card">' +
       '<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px">' +
       '<div class="ctitle" style="margin:0">Tank Health Score ' + tt('health_score') + '</div>' +
       '<div style="display:flex;align-items:baseline;gap:4px">' +
       '<span style="font-size:34px;font-weight:700;color:' + hs_col + ';line-height:1">' + hs + '</span>' +
       '<span style="font-size:13px;color:var(--muted)">/100</span>' +
       '<span style="font-size:22px;font-weight:700;color:' + hs_col + ';margin-left:6px">' + hs_grade + '</span>' +
       '</div></div>' +
       '<div style="height:10px;background:#e8edf2;border-radius:5px;overflow:hidden;margin-bottom:10px">' +
       '<div style="height:100%;width:' + hs + '%;background:' + hs_col + ';border-radius:5px"></div>' +
       '</div>' +
       '<div style="font-size:13px;font-weight:600;color:' + hs_col + ';margin-bottom:8px">' + hs_label + '</div>';
  if (hs_f.length === 0) {
    h += '<div style="font-size:13px;color:var(--ok)">&#x2714; All systems nominal &mdash; great job!</div>';
  } else {
    h += '<div style="font-size:11px;color:var(--muted);margin-bottom:4px;font-weight:600;text-transform:uppercase;letter-spacing:.5px">Points deducted</div>';
    hs_f.forEach(function(f) {
      h += '<div style="display:flex;justify-content:space-between;font-size:13px;padding:4px 0;border-top:1px solid #f0f4f8">' +
           '<span style="color:var(--text)">' + f.l + '</span>' +
           '<span style="color:' + f.c + ';font-weight:600">' + f.p + '</span></div>';
    });
  }
  h += '</div>';

  h += '<div class="card"><div class="ctitle">Last Water Reading';
  if (lr) h += '<small style="font-weight:400;color:var(--muted)"> ' + lr.date + '</small>';
  h += '</div>';
  if (lr) {
    var ps = [];
    if (has_therm) ps.push({k:'temp_f', l:'Temperature', u:t_lbl(), mn:rng&&rng.temp.ok?d_t(rng.temp.min):null, mx:rng&&rng.temp.ok?d_t(rng.temp.max):null, tox:false, conv:d_t});
    if (salt) {
      ps.push(
        {k:'salinity',  l:'Salinity',         u:'ppt', mn:33,  mx:36,  tox:false, conv:null},
        {k:'ammonia',   l:'Ammonia',          u:'ppm', mn:0,   mx:0,   tox:true,  conv:null},
        {k:'nitrite',   l:'Nitrite',          u:'ppm', mn:0,   mx:0,   tox:true,  conv:null},
        {k:'nitrate',   l:'Nitrate',          u:'ppm', mn:0,   mx:reef?5:20, tox:false, conv:null},
        {k:'ph',        l:'pH',               u:'',    mn:8.1, mx:8.4, tox:false, conv:null},
        {k:'kh',        l:'Alkalinity (KH)',  u:'dKH', mn:8,   mx:11,  tox:false, conv:null}
      );
      if (lr.calcium !== null && lr.calcium !== undefined)   ps.push({k:'calcium',   l:'Calcium',   u:'ppm', mn:380, mx:450,  tox:false, conv:null});
      if (lr.magnesium !== null && lr.magnesium !== undefined) ps.push({k:'magnesium', l:'Magnesium', u:'ppm', mn:1250,mx:1350, tox:false, conv:null});
      if (lr.phosphate !== null && lr.phosphate !== undefined) ps.push({k:'phosphate', l:'Phosphate', u:'ppm', mn:0,   mx:reef?0.03:0.5, tox:false, conv:null});
    } else {
    ps.push(
      {k:'ammonia',   l:'Ammonia',          u:'ppm', mn:0,  mx:0,  tox:true,  conv:null},
      {k:'nitrite',   l:'Nitrite',          u:'ppm', mn:0,  mx:0,  tox:true,  conv:null},
      {k:'nitrate',   l:'Nitrate',          u:'ppm', mn:0,  mx:40, tox:false, conv:null},
      {k:'ph',        l:'pH',               u:'',    mn:rng&&rng.ph.ok?rng.ph.min:null, mx:rng&&rng.ph.ok?rng.ph.max:null, tox:false, conv:null},
      {k:'gh',        l:'Hardness (GH)',    u:'dGH', mn:rng&&rng.gh.ok?rng.gh.min:null, mx:rng&&rng.gh.ok?rng.gh.max:null, tox:false, conv:null},
      {k:'kh',        l:'Carbonate Hardness (KH)', u:'dKH', mn:3, mx:8, tox:false, conv:null}
    );
    // Only show Ca/Mg rows if they were logged for this reading
    if (lr.calcium !== null && lr.calcium !== undefined) {
      ps.push({k:'calcium',   l:'Calcium (Ca)',   u:'ppm', mn:20, mx:60, tox:false, conv:null});
      ps.push({k:'magnesium', l:'Magnesium (Mg)', u:'ppm', mn:5,  mx:20, tox:false, conv:null});
    }
    }
    h += '<div class="tw"><table><tr><th>Parameter</th><th>Reading</th><th>Safe Range</th><th>Status</th></tr>';
    ps.forEach(function(p) {
      var raw = lr[p.k], val = (p.conv && raw !== null) ? p.conv(raw) : raw;
      var pill_html, rng_txt;
      if (cycling_active && (p.k === 'ammonia' || p.k === 'nitrite')) {
        pill_html = '<span class="pill pmuted" title="Normal during nitrogen cycle">Cycling</span>';
        rng_txt = 'Normal during cycle';
      } else {
        var c = cls_val(raw, p.k === 'temp_f' ? (rng&&rng.temp.ok?rng.temp.min:null) : p.mn, p.k === 'temp_f' ? (rng&&rng.temp.ok?rng.temp.max:null) : p.mx, p.tox);
        pill_html = pill(c);
        rng_txt = p.tox ? '0 ppm' : (p.mn !== null && p.mx !== null ? p.mn + '-' + p.mx + (p.u?' '+p.u:'') : '-');
      }
      h += '<tr><td>' + p.l + '</td><td>' + (val !== null ? val + (p.u?' '+p.u:'') : '-') + '</td><td style="color:var(--muted)">' + rng_txt + '</td><td>' + pill_html + '</td></tr>';
    });
    h += '</table></div>';
    // UIA — auto-calculated toxic ammonia fraction
    var dash_uia = calc_uia(lr.ammonia, lr.ph, lr.temp_f);
    if (dash_uia !== null) {
      if (cycling_active && !has_fish) {
        h += '<div style="font-size:12px;margin-top:6px;color:var(--muted)">Ammonia UIA: <strong>' + dash_uia + ' ppm</strong> <span class="pill pmuted" style="font-size:10px">Cycling</span> &mdash; fishless cycle, elevated UIA is expected and harmless without fish.</div>';
      } else {
        var uia_col = dash_uia === 0 ? 'var(--ok)' : dash_uia < 0.05 ? 'var(--warn)' : 'var(--danger)';
        var uia_lbl = dash_uia === 0 ? 'Safe' : dash_uia < 0.05 ? 'Caution' : 'Toxic';
        var uia_temp_note = uia_temp_defaulted(lr.temp_f) ? ' <span style="color:var(--muted)">(temp assumed 25&deg;C)</span>' : '';
        h += '<div style="font-size:12px;margin-top:6px">Ammonia UIA (toxic fraction): <strong style="color:' + uia_col + '">' + dash_uia + ' ppm</strong>' +
             ' <span class="pill p' + (dash_uia === 0 ? 'ok' : dash_uia < 0.05 ? 'warn' : 'danger') + '" style="font-size:10px">' + uia_lbl + '</span>' +
             uia_temp_note +
             '<span style="color:var(--muted)"> &mdash; danger threshold 0.05 ppm</span></div>';
      }
    }
    // Per-parameter recommendations when values are out of range
    var w_recs = _dcomp ? _dcomp.water_recs : [];
    if (w_recs.length) {
      h += '<div style="margin-top:10px"><div style="font-size:12px;font-weight:600;margin-bottom:6px">&#x1F527; What to do</div>';
      w_recs.forEach(function(r) {
        h += '<div style="display:flex;gap:8px;font-size:12px;margin-bottom:5px;padding:7px 10px;' +
             'background:' + (r.level === 'danger' ? '#fff0f0' : '#fff8e5') + ';' +
             'border-left:3px solid ' + (r.level === 'danger' ? 'var(--danger)' : 'var(--warn)') + ';border-radius:0 6px 6px 0">' +
             '<strong style="flex-shrink:0;color:' + (r.level === 'danger' ? 'var(--danger)' : 'var(--warn)') + '">' + r.param + ':</strong>' +
             '<span>' + r.msg + '</span></div>';
      });
      h += '</div>';
    }
    // Ca:Mg ratio note when both are logged
    if (lr.calcium !== null && lr.calcium !== undefined && lr.magnesium !== null && lr.magnesium !== undefined && lr.magnesium > 0) {
      var ca_mg_ratio = Math.round(lr.calcium / lr.magnesium * 10) / 10;
      var ratio_cls = ca_mg_ratio >= 3 && ca_mg_ratio <= 5 ? 'var(--ok)' : ca_mg_ratio >= 2 && ca_mg_ratio <= 6 ? 'var(--warn)' : 'var(--danger)';
      h += '<div style="font-size:12px;margin-top:6px">Ca:Mg ratio: <strong style="color:' + ratio_cls + '">' + ca_mg_ratio + ':1</strong>' +
           '<span style="color:var(--muted)"> &mdash; ideal is 3:1 to 5:1 for planted tanks</span></div>';
    }
  } else {
    h += '<p class="emsg">No readings yet. Go to the Logs tab to add one.</p>';
  }
  h += '</div>';
  if (tank.notes) h += '<div class="card"><div class="ctitle">Notes</div><p style="font-size:13px;color:var(--muted)">' + esc(tank.notes) + '</p></div>';
  h += '<div style="display:flex;gap:8px;flex-wrap:wrap">' +
       '<button class="btn bg bs" onclick="do_edit_tank()">Edit Tank</button>' +
       '<button class="btn bd bs" onclick="do_del_tank()">Delete Tank</button></div>';
  el.innerHTML = h;
}

// ===== SOURCE WATER =====
function open_sw_modal() {
  var d = ld(), tid = at();
  var tank = d.tanks.find(function(t){ return t.id === tid; }); if (!tank) return;
  var sw = tank.source_water || {};
  var types = ['Tap','RO','RO + Remineralised','Well','Rainwater'];
  om('<div class="mtitle">Source Water Profile</div>' +
    fg('Water Type', '<select id="sw_type" style="width:100%">' + types.map(function(t){ return '<option value="' + t + '"' + (sw.type===t?' selected':'') + '>' + t + '</option>'; }).join('') + '</select>') +
    '<div class="frow">' +
    fgh('pH', '<input type="number" id="sw_ph" step="0.01" placeholder="e.g. 7.2" value="' + (sw.ph!=null?sw.ph:'') + '">', '') +
    fgh('KH (dKH)', '<input type="number" id="sw_kh" step="0.1" placeholder="e.g. 3" value="' + (sw.kh!=null?sw.kh:'') + '">', '') +
    '</div><div class="frow">' +
    fgh('GH (dGH)', '<input type="number" id="sw_gh" step="0.1" placeholder="e.g. 6" value="' + (sw.gh!=null?sw.gh:'') + '">', '') +
    fgh('TDS (ppm)', '<input type="number" id="sw_tds" step="1" placeholder="e.g. 150" value="' + (sw.tds!=null?sw.tds:'') + '">', '') +
    '</div>' +
    '<div class="mact"><button class="btn bg" onclick="cm()">Cancel</button><button class="btn bp" onclick="save_sw()">Save</button></div>');
}
function save_sw() {
  var d = ld(), tid = at();
  var sw = {
    type: (document.getElementById('sw_type')||{}).value || 'Tap',
    ph:  (document.getElementById('sw_ph')  && document.getElementById('sw_ph').value)  ? parseFloat(document.getElementById('sw_ph').value)  : null,
    kh:  (document.getElementById('sw_kh')  && document.getElementById('sw_kh').value)  ? parseFloat(document.getElementById('sw_kh').value)  : null,
    gh:  (document.getElementById('sw_gh')  && document.getElementById('sw_gh').value)  ? parseFloat(document.getElementById('sw_gh').value)  : null,
    tds: (document.getElementById('sw_tds') && document.getElementById('sw_tds').value) ? parseFloat(document.getElementById('sw_tds').value) : null
  };
  d.tanks = d.tanks.map(function(t){ return t.id === tid ? Object.assign({}, t, {source_water:sw}) : t; });
  sv(d); cm(); r_life();
}
function calc_blend() {
  var pct_el = document.getElementById('blend_pct');
  var out_el = document.getElementById('blend_out');
  if (!pct_el || !out_el) return;
  var pct = parseFloat(pct_el.value) || 25;
  document.getElementById('blend_pct_lbl').textContent = pct + '%';
  var d = ld(), tid = at();
  var tank = d.tanks.find(function(t){ return t.id === tid; });
  var sw = tank ? (tank.source_water || {}) : {};
  var lr = last_r(tid);
  var rng = overlap(tid);
  var params = [
    {k:'ph',  l:'pH',    mn: rng&&rng.ph.ok?rng.ph.min:null, mx: rng&&rng.ph.ok?rng.ph.max:null, tox:false},
    {k:'kh',  l:'KH (dKH)', mn:3, mx:8, tox:false},
    {k:'gh',  l:'GH (dGH)', mn: rng&&rng.gh&&rng.gh.ok?rng.gh.min:null, mx: rng&&rng.gh&&rng.gh.ok?rng.gh.max:null, tox:false},
    {k:'tds', l:'TDS (ppm)', mn:null, mx:null, tox:false}
  ];
  var row_html = '';
  params.forEach(function(p) {
    var cur = lr ? lr[p.k] : null;
    var src = sw[p.k];
    if (cur === null || cur === undefined || src === null || src === undefined) return;
    var predicted = Math.round((cur * (1 - pct/100) + src * (pct/100)) * 100) / 100;
    var cls = cls_val(predicted, p.mn, p.mx, p.tox);
    var icon = cls === 'ok' ? '&#x2714;' : cls === 'warn' ? '&#x26A0;' : '&#x2715;';
    var col = cls === 'ok' ? 'var(--ok)' : cls === 'warn' ? 'var(--warn)' : 'var(--danger)';
    row_html += '<tr><td>' + p.l + '</td><td style="color:var(--muted)">' + cur + '</td><td style="font-weight:600;color:' + col + '">' + predicted + '</td><td style="color:' + col + '">' + icon + '</td></tr>';
  });
  out_el.innerHTML = row_html ? '<table><tr><th>Parameter</th><th>Current</th><th>After WC</th><th></th></tr>' + row_html + '</table>' : '<p style="color:var(--muted);font-size:13px">Log water parameters and set your source water profile to see blend predictions.</p>';
}

// ===== LIFE TAB =====
function move_from_qt(sid) {
  var d = ld();
  var real_tanks = d.tanks.filter(function(t){ return !t.preview && !t.is_qt && t.id !== at(); });
  if (!real_tanks.length) { alert('No display tanks available. Add a non-quarantine tank first.'); return; }
  var opts = real_tanks.map(function(t){ return '<option value="' + t.id + '">' + esc(t.name) + '</option>'; }).join('');
  om('<div class="mtitle">&#x27A1; Move to Display Tank</div>' +
     '<form onsubmit="confirm_move_from_qt(event)">' +
     '<input type="hidden" name="sid" value="' + sid + '">' +
     fg('Destination tank', '<select name="dest_tid">' + opts + '</select>') +
     '<div class="mact"><button type="button" class="btn bg" onclick="cm()">Cancel</button>' +
     '<button type="submit" class="btn bp">Move Fish</button></div></form>');
}
function confirm_move_from_qt(e) {
  e.preventDefault(); var f = e.target;
  var d = ld(), sid = f.sid.value, dest_tid = f.dest_tid.value;
  var s = d.stock.find(function(x){ return x.id === sid; }); if (!s) { cm(); return; }
  var src_tank = d.tanks.find(function(t){ return t.id === s.tank_id; });
  var dst_tank = d.tanks.find(function(t){ return t.id === dest_tid; });
  d.stock = d.stock.map(function(x) {
    if (x.id !== sid) return x;
    var upd = Object.assign({}, x, {tank_id: dest_tid});
    delete upd.qt_start; delete upd.qt_days; delete upd.qt_dest_id;
    return upd;
  });
  if (!d.maint_log) d.maint_log = [];
  d.maint_log.push({id:gid(), tank_id:s.tank_id, date:today_str(), task_type:'QT Transfer', task_name:'QT Complete',
    notes:esc(s.display_name||s.species_id) + ' moved from ' + (src_tank?esc(src_tank.name):'QT') + ' to ' + (dst_tank?esc(dst_tank.name):'display tank')});
  sv(d); cm(); r_life();
}
function r_life() {
  var tid = at(), d = ld(), el = document.getElementById('p-life');
  if (!d.tanks.find(function(t){return t.id===tid;})) { el.innerHTML = no_tank(); return; }
  check_reservoir_auto_dose();
  d = ld();
  var salt = is_salt(tid);
  var fert_label = salt ? 'Additives' : 'Fertilizers';
  var eq = d.equip.filter(function(x){return x.tank_id===tid;});
  var pl = d.plants.filter(function(x){return x.tank_id===tid;});
  var sk = d.stock.filter(function(x){return x.tank_id===tid;});
  var h = '';

  // QT Status card — shown only for quarantine tanks
  var tank_qt = d.tanks.find(function(t){ return t.id === tid; });
  if (tank_qt && tank_qt.is_qt) {
    var qt_sk = sk.filter(function(s){ return s.qt_start; });
    h += '<div class="card" style="border-left:4px solid #9b59b6"><div class="ctitle" style="margin-bottom:10px">&#x1F52C; Quarantine Status</div>';
    if (!qt_sk.length) {
      h += '<div class="cinfo" style="font-size:13px">No fish currently tracked. Add livestock to this tank to begin quarantine monitoring.</div>';
    } else {
      qt_sk.forEach(function(s) {
        var qt_total = s.qt_days || 28;
        var elapsed = day_diff(s.qt_start, today_str());
        var remaining = Math.max(0, qt_total - elapsed);
        var pct = Math.min(100, Math.round(elapsed / qt_total * 100));
        var done = elapsed >= qt_total;
        h += '<div style="border-top:1px solid #f0f4f8;padding:10px 0">' +
             '<div style="display:flex;align-items:center;justify-content:space-between">' +
             '<div>' +
             '<div style="font-size:14px;font-weight:600">' + esc(s.display_name||s.species_id) + (s.qty>1?' \xD7'+s.qty:'') + '</div>' +
             '<div style="font-size:12px;color:var(--muted);margin-top:2px">' +
             (done ? '<span style="color:var(--ok);font-weight:600">&#x2714; QT complete — ready to move</span>' : 'Day ' + elapsed + ' of ' + qt_total + ' — ' + remaining + ' day' + (remaining!==1?'s':'') + ' left') +
             '</div></div>';
        if (done) {
          h += '<button class="btn bp bs" data-id="' + s.id + '" onclick="move_from_qt(this.dataset.id)">Move &#x27A1;</button>';
        }
        h += '</div>';
        h += '<div style="height:6px;background:#eee;border-radius:3px;margin-top:8px">' +
             '<div style="height:6px;background:' + (done ? 'var(--ok)' : '#9b59b6') + ';border-radius:3px;width:' + pct + '%;transition:width .3s"></div></div>';
        h += '</div>';
      });
    }
    h += '</div>';
  }

  h += '<div class="card"><div class="ctitle">Equipment <button class="btn bp bs" onclick="do_add_equip()">+ Add</button></div>';
  if (eq.length) {
    h += '<div class="tw"><table><tr><th>Type</th><th>Name</th><th>Brand</th><th>Configuration</th><th>Notes</th><th></th></tr>';
    eq.forEach(function(e) {
      var cfg_txt = eq_cfg_txt(e);
      var type_badge = '';
      if (e.type === 'CO2 System') {
        var co2_cfg = e.config || {};
        var co2_active = co2_cfg.bps > 0 || co2_cfg.hours > 0;
        var co2_type_short = co2_cfg.co2_type ? co2_cfg.co2_type.replace('Pressurized / Paintball','Pressurized').replace('DIY Yeast','DIY').replace('Liquid Supplement','Liquid') : '';
        type_badge = ' <span style="background:' + (co2_active ? 'var(--ok)' : 'var(--muted)') + ';color:#fff;font-size:10px;font-weight:700;padding:1px 6px;border-radius:8px;white-space:nowrap">&#x1F4A8; ' + (co2_active ? (co2_type_short || 'Active') : 'Not configured') + '</span>';
      }
      if (e.type === 'CO2 Drop Checker') {
        var dc_col = (e.config || {}).dc_color;
        var dc_bg = dc_col === 'Green' ? '#3ab87a' : dc_col === 'Blue' ? '#4db8d4' : dc_col === 'Yellow' ? '#e8a838' : '#aab';
        var dc_lbl = dc_col === 'Green' ? '&#x1F7E2; Ideal' : dc_col === 'Blue' ? '&#x1F535; Low CO2' : dc_col === 'Yellow' ? '&#x1F7E1; High CO2' : 'Not checked';
        type_badge = ' <span style="background:' + dc_bg + ';color:#fff;font-size:10px;font-weight:700;padding:1px 6px;border-radius:8px;white-space:nowrap">' + dc_lbl + '</span>';
      }
      h += '<tr><td>' + esc(e.type) + type_badge + '</td><td>' + esc(e.name) + '</td><td>' + esc(e.brand) + '</td>' +
           '<td style="font-size:12px;color:' + (cfg_txt === '-' ? 'var(--muted)' : 'var(--text)') + '">' + esc(cfg_txt) + '</td>' +
           '<td>' + esc(e.notes) + '</td>' +
           '<td style="white-space:nowrap">' +
           '<button class="btn bg bs" data-id="' + e.id + '" onclick="do_edit_equip(this.dataset.id)">Edit</button> ' +
           '<button class="btn bd bs" data-id="' + e.id + '" onclick="del_equip(this.dataset.id);r_life()">&#x2715;</button></td></tr>';
    });
    h += '</table></div>';
  } else h += '<p class="emsg">No equipment added yet.</p>';
  h += '</div>';

  if (!salt) {
    h += '<div class="card"><div class="ctitle">Plants <button class="btn bp bs" onclick="do_add_plant()">+ Add</button></div>';
    if (pl.length) {
      h += '<div style="display:flex;align-items:center;gap:8px;margin-bottom:8px;flex-wrap:wrap">' +
        '<input type="text" id="pl_list_q" placeholder="Search plants..." oninput="filter_pl_list()" style="flex:1;min-width:120px;padding:5px 8px;border:1px solid #ccd5de;border-radius:4px;font-size:12px">' +
        '<select id="pl_list_pos" onchange="filter_pl_list()" style="width:auto">' +
        '<option value="">All positions</option><option value="Foreground">Foreground</option><option value="Midground">Midground</option><option value="Background">Background</option><option value="Floating">Floating</option><option value="Emersed">Emersed</option>' +
        '</select></div>';
      h += '<div class="tw"><table id="pl_list_tbl"><tr><th>Plant</th><th>Qty</th><th>Position</th><th>Light</th><th>CO2</th><th>Added</th><th>Notes</th><th></th></tr>';
      pl.forEach(function(p) {
        var pd = _pl[p.plant_id];
        var light_txt = pd ? pd.light : '-';
        var co2_txt = pd ? (pd.co2 ? '<span style="color:var(--warn);font-weight:700">Yes</span>' : 'No') : '-';
        var pos_txt = pd ? (_group_pos[pd.group] || '') : '';
        var pos_color = pos_txt === 'Foreground' ? 'var(--ok)' : pos_txt === 'Background' ? 'var(--deep)' : pos_txt === 'Floating' ? '#4db8d4' : pos_txt === 'Emersed' ? 'var(--muted)' : 'var(--mid)';
        h += '<tr data-pname="' + esc((p.name||'').toLowerCase()) + '" data-ppos="' + esc(pos_txt) + '">' +
             '<td><strong>' + esc(p.name) + '</strong>' + (pd ? '<br><small style="color:var(--muted)">' + pd.diff + '</small>' : '') + '</td>' +
             '<td>' + p.qty + '</td>' +
             '<td>' + (pos_txt ? '<span style="color:' + pos_color + ';font-weight:600;font-size:11px">' + pos_txt + '</span>' : '-') + '</td>' +
             '<td>' + light_txt + '</td><td>' + co2_txt + '</td>' +
             '<td>' + p.added_date + '</td><td>' + esc(p.notes) + '</td>' +
             '<td style="white-space:nowrap"><button class="btn bg bs" data-id="' + p.id + '" onclick="do_edit_plant(this.dataset.id)">Edit</button> <button class="btn bd bs" data-id="' + p.id + '" onclick="del_plant(this.dataset.id);r_life()">&#x2715;</button></td></tr>';
      });
      h += '</table></div>';
    } else h += '<p class="emsg">No plants added yet.</p>';
    h += '</div>';
  }

  var fr = d.ferts.filter(function(x){return x.tank_id===tid;});
  h += '<div class="card"><div class="ctitle">Livestock <button class="btn bp bs" onclick="do_add_stock()">+ Add</button></div>';
  if (sk.length) {
    var tank_life = d.tanks.find(function(t){ return t.id === tid; });
    var sp_all_life = get_sp(d, tid);
    var small_tank_warns = [];
    sk.forEach(function(s) {
      var sp = sp_all_life[s.species_id];
      if (sp && sp.min_gal && tank_life && tank_life.gallons < sp.min_gal) {
        small_tank_warns.push(sp.name + ' needs ' + d_v(sp.min_gal) + ' ' + v_lbl() + ' min');
      }
    });
    if (small_tank_warns.length) {
      h += '<div style="background:#fde0e0;border-radius:6px;padding:8px 10px;font-size:12px;color:#a01818;font-weight:600;margin-bottom:10px">&#x26A0; Tank may be too small: ' + small_tank_warns.join('; ') + '</div>';
    }
    h += '<div class="tw"><table><tr><th>Species</th><th>Qty</th><th>Gender</th><th>Adult Size</th><th>Bioload</th><th>Added</th><th>Notes</th><th></th></tr>';
    var qty_by_sp_life = {};
    sk.forEach(function(s){ qty_by_sp_life[s.species_id] = (qty_by_sp_life[s.species_id] || 0) + s.qty; });
    sk.forEach(function(s) {
      var sp = sp_all_life[s.species_id];
      var bl = sp ? sp.bioload : 0;
      var bl_color = bl <= 1 ? 'var(--ok)' : bl <= 3 ? 'var(--warn)' : 'var(--danger)';
      var bl_lbl = bl <= 1 ? 'Low' : bl <= 3 ? 'Med' : 'High';
      var bl_contrib = sp && sp.inv ? Math.round(bl * s.qty * 0.3 * 10) / 10 : bl * s.qty;
      var bl_inv_tag = sp && sp.inv ? ' <span style="font-size:10px;color:var(--muted)">(Inv.)</span>' : '';
      var too_small = sp && sp.min_gal && tank_life && tank_life.gallons < sp.min_gal;
      var too_few = sp && sp.min_fish && sp.min_fish > 1 && (qty_by_sp_life[s.species_id] || s.qty) < sp.min_fish;
      var gender_txt = (s.male || s.female) ? ((s.male||0) + 'M / ' + (s.female||0) + 'F') : (sp && sp.breeds ? '<span style="color:var(--muted);font-size:11px">—</span>' : '');
      var sp_name = sp ? sp.name : 'Unknown';
      var custom_tag = (s.display_name && s.display_name !== sp_name) ? '<div style="font-size:11px;color:var(--muted);font-style:italic">' + esc(s.display_name) + '</div>' : '';
      h += '<tr><td>' + sp_name + (too_small ? ' <span style="color:var(--danger)" title="Tank too small">&#x26A0;</span>' : '') + custom_tag + '</td>' +
           '<td>' + s.qty + (too_few ? ' <span style="color:var(--warn);font-size:11px" title="Recommended minimum: ' + sp.min_fish + '">&#x26A0; min ' + sp.min_fish + '</span>' : '') + '</td>' +
           '<td style="font-size:12px;white-space:nowrap">' + gender_txt + '</td>' +
           '<td style="font-size:12px">' + (sp && sp.size_in ? sp.size_in + '"' : '-') + '</td>' +
           '<td><span style="font-size:12px;font-weight:700;color:' + bl_color + '">' + bl_lbl + bl_inv_tag + ' (' + bl_contrib + ')</span></td>' +
           '<td>' + s.added_date + '</td><td>' + esc(s.notes) + '</td>' +
           '<td style="white-space:nowrap"><button class="btn bg bs" data-id="' + s.id + '" onclick="do_edit_stock(this.dataset.id)">Edit</button> <button class="btn bd bs" data-id="' + s.id + '" onclick="del_stock(this.dataset.id);r_life()">&#x2715;</button></td></tr>';
    });
    h += '</table></div>';
  } else h += '<p class="emsg">No livestock added yet.</p>';
  h += '</div>';

  h += '<div class="card"><div class="ctitle">' + fert_label + ' <button class="btn bp bs" onclick="do_add_fert()">+ Add</button> <button class="btn bp bs" onclick="do_add_reservoir()">+ Add Reservoir</button> <button class="btn bg bs" onclick="do_reservoir_calc(null)">Calculator</button></div>';
  if (fr.length) {
    h += '<div class="tw"><table><tr><th>Name</th><th>Notes</th><th></th></tr>';
    fr.forEach(function(f) {
      var auto_badge = f.automated ? ' <span class="pill pok" style="font-size:10px">Auto</span>' : '';
      h += '<tr><td><strong>' + esc(f.name) + '</strong>' + auto_badge + '</td>' +
           '<td>' + esc(f.notes) + '</td>' +
           '<td style="white-space:nowrap"><button class="btn bg bs" data-id="' + f.id + '" onclick="do_edit_fert(this.dataset.id)">Edit</button> <button class="btn bd bs" data-id="' + f.id + '" onclick="del_fert(this.dataset.id)">&#x2715;</button></td></tr>';
    });
    h += '</table></div>';
  } else h += '<p class="emsg">No ' + fert_label.toLowerCase() + ' added. Add one to get dosing reminders in the Recommended Schedule.</p>';

  // Dosing Reservoirs — grouped inside the Fertilizers card
  var res_list = d.reservoirs.filter(function(x){return x.tank_id===tid;});
  if (res_list.length) {
    h += '<div style="border-top:1px solid #dde;margin-top:12px;padding-top:10px">' +
         '<div style="font-weight:600;font-size:13px;margin-bottom:8px;color:var(--mid)">Dosing Reservoirs</div>';
    res_list.forEach(function(r) {
      h += '<div style="border:1px solid #dde;border-radius:6px;padding:8px 12px;margin-bottom:6px;display:flex;align-items:center;gap:6px;flex-wrap:wrap">' +
        '<strong style="flex:1">' + esc(r.name) + '</strong>' +
        '<button class="btn bg bs" style="font-size:12px" data-id="' + r.id + '" onclick="do_topup_reservoir(this.dataset.id)">Top up</button>' +
        '<button class="btn bg bs" style="font-size:12px" data-id="' + r.id + '" onclick="do_log_res_dose(this.dataset.id)">Log Dose</button>' +
        '<button class="btn bg bs" style="font-size:12px" data-id="' + r.id + '" onclick="do_reservoir_calc(this.dataset.id)">Calc</button>' +
        '<button class="btn bg bs" style="font-size:12px" data-id="' + r.id + '" onclick="do_edit_reservoir(this.dataset.id)">Edit</button>' +
        '<button class="btn bd bs" style="font-size:12px" data-id="' + r.id + '" onclick="del_reservoir(this.dataset.id)">&#x2715;</button>' +
        '</div>';
    });
    h += '</div>';
  }
  h += '</div>';

  // Daily Timer Schedule card
  var tank_sched = d.tanks.find(function(x){return x.id===tid;});
  h += '<div class="card"><div class="ctitle">Daily Timer Schedule <button class="btn bg bs" onclick="do_edit_schedule()">Edit</button></div>';
  var sched_rows = [
    {label:'Light',    on: tank_sched && tank_sched.sched_light_on, off: tank_sched && tank_sched.sched_light_off},
    {label:'Airstone', on: tank_sched && tank_sched.sched_air_on,   off: tank_sched && tank_sched.sched_air_off}
  ];
  if (!salt) sched_rows.splice(1, 0, {label:'CO2', on: tank_sched && tank_sched.sched_co2_on, off: tank_sched && tank_sched.sched_co2_off});
  var any_set = sched_rows.some(function(r){return r.on || r.off;});
  if (!any_set) {
    h += '<p class="emsg">No times set. Tap Edit to add on/off times for light, CO2, and airstone.</p>';
  } else {
    sched_rows.forEach(function(row) {
      h += '<div style="display:flex;align-items:center;gap:8px;margin-bottom:7px;font-size:13px">';
      h += '<span style="font-weight:600;min-width:70px">' + row.label + ':</span>';
      if (row.on && row.off) {
        var dur = sched_dur_h(parse_sched_min(row.on), parse_sched_min(row.off));
        h += '<span>' + row.on + ' &rarr; ' + row.off + '</span> <span style="color:var(--muted);font-size:12px">(' + dur + ' h)</span>';
      } else {
        h += '<span style="color:var(--muted)">Not set</span>';
      }
      h += '</div>';
    });
  }
  h += '</div>';

  // Source Water card — hidden for now
  // var sw_data = (tank_qt||{}).source_water || {};
  // h += ... (source water card) ...

  el.innerHTML = h;
}

// ===== WATER LOG =====
function wlog_cls(key, val, tid) {
  if (val === null || val === undefined || val === '') return '';
  val = parseFloat(val);
  var salt = is_salt(tid || at()), reef = is_reef(tid || at());
  if (key === 'salinity')
    return val >= 33 && val <= 36 ? 'var(--ok)' : val >= 30 && val <= 38 ? 'var(--warn)' : 'var(--danger)';
  if (key === 'ammonia' || key === 'nitrite')
    return val === 0 ? 'var(--ok)' : val <= 0.25 ? 'var(--warn)' : 'var(--danger)';
  if (key === 'uia')
    return val === 0 ? 'var(--ok)' : val < 0.05 ? 'var(--warn)' : 'var(--danger)';
  if (key === 'nitrate') {
    if (salt) return reef ? (val <= 5 ? 'var(--ok)' : val <= 10 ? 'var(--warn)' : 'var(--danger)') : (val <= 20 ? 'var(--ok)' : val <= 40 ? 'var(--warn)' : 'var(--danger)');
    return val <= 20 ? 'var(--ok)' : val <= 40 ? 'var(--warn)' : 'var(--danger)';
  }
  if (key === 'ph') {
    if (salt) return val >= 8.1 && val <= 8.4 ? 'var(--ok)' : val >= 8.0 && val <= 8.5 ? 'var(--warn)' : 'var(--danger)';
    return val >= 6.5 && val <= 7.5 ? 'var(--ok)' : val >= 6.0 && val <= 8.0 ? 'var(--warn)' : 'var(--danger)';
  }
  if (key === 'gh') {
    if (salt) return '';
    return val >= 72 && val <= 215 ? 'var(--ok)' : val >= 36 && val <= 268 ? 'var(--warn)' : 'var(--danger)';
  }
  if (key === 'calcium') {
    if (salt) return val >= 380 && val <= 450 ? 'var(--ok)' : val >= 350 && val <= 500 ? 'var(--warn)' : 'var(--danger)';
    return val >= 20 && val <= 60 ? 'var(--ok)' : val >= 10 && val <= 80 ? 'var(--warn)' : 'var(--danger)';
  }
  if (key === 'magnesium') {
    if (salt) return val >= 1250 && val <= 1350 ? 'var(--ok)' : val >= 1150 && val <= 1500 ? 'var(--warn)' : 'var(--danger)';
    return val >= 5 && val <= 20 ? 'var(--ok)' : val >= 2 && val <= 30 ? 'var(--warn)' : 'var(--danger)';
  }
  if (key === 'kh') {
    if (salt) return val >= 8 && val <= 11 ? 'var(--ok)' : val >= 7 && val <= 13 ? 'var(--warn)' : 'var(--danger)';
    return val < 1 ? 'var(--danger)' : val < 3 ? 'var(--warn)' : val <= 8 ? 'var(--ok)' : val <= 12 ? 'var(--warn)' : 'var(--danger)';
  }
  if (key === 'phosphate') {
    if (salt && reef) return val <= 0.03 ? 'var(--ok)' : val <= 0.1 ? 'var(--warn)' : 'var(--danger)';
    if (salt) return val <= 0.5 ? 'var(--ok)' : val <= 1.0 ? 'var(--warn)' : 'var(--danger)';
  }
  return '';
}
function wlog_lbl(key, val, tid) {
  if (val === null || val === undefined || val === '') return '&mdash;';
  val = parseFloat(val);
  var salt = is_salt(tid || at()), reef = is_reef(tid || at());
  if (key === 'salinity')
    return val < 30 ? 'Too low' : val < 33 ? 'Low' : val <= 36 ? 'Ideal' : val <= 38 ? 'High' : 'Too high';
  if (key === 'ammonia' || key === 'nitrite')
    return val === 0 ? 'Safe' : val <= 0.25 ? 'Trace' : 'Toxic';
  if (key === 'uia')
    return val === 0 ? 'Safe' : val < 0.05 ? 'Caution' : 'Toxic';
  if (key === 'nitrate') {
    if (salt && reef) return val <= 5 ? 'Reef OK' : val <= 10 ? 'Elevated' : 'Too high';
    return val <= 20 ? 'Good' : val <= 40 ? 'High' : 'Danger';
  }
  if (key === 'ph') {
    if (salt) return val < 8.0 ? 'Too low' : val < 8.1 ? 'Slightly low' : val <= 8.4 ? 'Ideal' : val <= 8.5 ? 'Slightly high' : 'Too high';
    return val < 6.0 ? 'Too acidic' : val <= 6.5 ? 'Slightly low' : val <= 7.5 ? 'Ideal' : val <= 8.0 ? 'Slightly high' : 'Too high';
  }
  if (key === 'gh') {
    if (salt) return 'N/A';
    return val < 36 ? 'Too soft' : val <= 72 ? 'Soft' : val <= 215 ? 'Good' : val <= 268 ? 'Hard' : 'Very hard';
  }
  if (key === 'calcium') {
    if (salt) return val < 350 ? 'Low' : val < 380 ? 'Slightly low' : val <= 450 ? 'Good' : val <= 500 ? 'Slightly high' : 'High';
    return val < 10 ? 'Low' : val <= 20 ? 'Slightly low' : val <= 60 ? 'Good' : val <= 80 ? 'Slightly high' : 'High';
  }
  if (key === 'magnesium') {
    if (salt) return val < 1150 ? 'Low' : val < 1250 ? 'Slightly low' : val <= 1350 ? 'Good' : val <= 1500 ? 'Slightly high' : 'High';
    return val < 2 ? 'Low' : val <= 5 ? 'Slightly low' : val <= 20 ? 'Good' : val <= 30 ? 'Slightly high' : 'High';
  }
  if (key === 'kh') {
    if (salt) return val < 7 ? 'Too low' : val < 8 ? 'Low' : val <= 11 ? 'Good' : val <= 13 ? 'High' : 'Too high';
    return val < 1 ? 'Critical' : val < 3 ? 'Low' : val <= 8 ? 'Good' : val <= 12 ? 'High' : 'Very high';
  }
  return '';
}
function wlog_arrow(cur, prev) {
  if (prev === null || prev === undefined || cur === null || cur === undefined) return '';
  var diff = parseFloat(cur) - parseFloat(prev);
  if (Math.abs(diff) < 0.001) return '';
  return diff > 0 ? ' <span style="color:var(--muted);font-size:10px">&#x2191;</span>' : ' <span style="color:var(--muted);font-size:10px">&#x2193;</span>';
}
function wlog_cell(key, val, prev_val, tid) {
  if (val === null || val === undefined || val === '') return '<td>&mdash;</td>';
  var col = wlog_cls(key, val, tid);
  var lbl = wlog_lbl(key, val, tid);
  var arr = wlog_arrow(val, prev_val);
  var style = col ? 'color:' + col + ';font-weight:600' : '';
  return '<td style="' + style + '">' + val + arr + '<br><span style="font-size:10px;font-weight:400;color:var(--muted)">' + lbl + '</span></td>';
}
function r_wlog() {
  var tid = at(), d = ld(), el = document.getElementById('p-wlog');
  if (!d.tanks.find(function(t){return t.id===tid;})) { el.innerHTML = no_tank(); return; }
  var salt = is_salt(tid), reef = is_reef(tid);
  var has_therm = d.equip.some(function(e){ return e.tank_id === tid && e.type === 'Thermometer'; });
  var has_co2_eq = !salt && d.equip.some(function(e){ return e.tank_id === tid && e.type === 'CO2 System'; });
  var prev_r = last_r(tid);
  var last_gh_val = prev_r ? prev_r.gh : null;
  var last_gh_ppm = last_gh_val !== null ? Math.round(last_gh_val * 17.9 * 10) / 10 : null;
  var gh_hint = last_gh_ppm !== null
    ? 'Last reading: ' + last_gh_val + ' dGH (' + last_gh_ppm + ' ppm) &mdash; update only after a water change.'
    : 'Enter ppm from your test kit (BIONIX: drops &times; 25). Ideal: 71&ndash;215 ppm (4&ndash;12 dGH). Converted to dGH automatically.';
  var td = today_str();
  var h = '<div class="card"><div class="ctitle">Add Water Reading</div>' +
    '<form id="wf" onsubmit="sub_water(event)">' +
    (has_co2_eq ? '<div style="background:#e8f4fb;border-radius:6px;padding:8px 12px;margin-bottom:10px;font-size:13px">' +
      '<label style="display:flex;align-items:center;gap:8px;cursor:pointer">' +
      '<input type="checkbox" name="co2_on" value="1" checked style="width:16px;height:16px"> ' +
      '<span><strong>CO2 was running</strong> when this sample was taken</span></label></div>' : '') +
    '<div class="frow">' +
    fgh('Date', '<input type="date" name="date" value="' + td + '" required>', '') +
    (has_therm ? fgh('Temperature (' + t_lbl() + ')', '<input type="number" name="tf" step="0.1" placeholder="e.g. ' + (get_pref().temp === 'C' ? '24' : '76') + '">', 'Stable temp is as important as the number itself.') : '') +
    (salt ? fgh('Salinity', '<div style="display:flex;gap:6px;align-items:center"><input type="number" name="salinity_val" step="0.1" placeholder="35" style="flex:1"><select name="salinity_unit" style="width:70px"><option value="ppt">ppt</option><option value="sg">SG</option></select></div>', 'Target: 33&ndash;36 ppt (1.022&ndash;1.026 SG). Top off with RODI water only &mdash; never add dry salt during top-off.') : '') +
    fgh('Ammonia TAN (ppm) ' + tt('ammonia'), '<input type="number" name="nh3" step="0.01" placeholder="e.g. 0">', 'Enter TAN from the colour card. Target: 0 ppm. UIA (toxic fraction) is calculated automatically from TAN + pH + temperature.') +
    fgh('Nitrite (ppm)', '<input type="number" name="no2" step="0.01" placeholder="e.g. 0">', 'Target: 0 ppm. Toxic even at 0.25 ppm. Spikes during cycling.') +
    '</div><div class="frow">' +
    fgh('Nitrate (ppm)', '<input type="number" name="no3" step="0.1" placeholder="e.g. ' + (salt ? (reef ? '2' : '10') : '10') + '">', (salt ? (reef ? 'Reef target: &lt; 5 ppm. Elevated nitrate stresses corals.' : 'FOWLR target: &lt; 20 ppm.') : 'Keep below 20 ppm. Reduced by regular water changes.')) +
    fgh('pH', '<input type="number" name="ph" step="0.01" placeholder="e.g. ' + (salt ? '8.2' : '7.0') + '">', (salt ? 'Target: 8.1&ndash;8.4. Stability matters most. RODI top-offs help maintain pH.' : 'Stability matters more than exact value. Avoid sudden changes.')) +
    (!salt ? fgh('Hardness GH (ppm) ' + tt('gh'), '<input type="number" name="gh" step="1"' + (last_gh_ppm !== null ? ' value="' + last_gh_ppm + '"' : ' placeholder="e.g. 143"') + '>', gh_hint) : '') +
    fgh('Carbonate Hardness KH (ppm) ' + tt('kh'), '<input type="number" name="kh" step="1" placeholder="e.g. ' + (salt ? '160' : '107') + '">', (salt ? 'Marine alkalinity. BIONIX: B drops &times; 25 = ppm. Target: 8&ndash;11 dKH (143&ndash;196 ppm).' : 'BIONIX: B drops &times; 25 = ppm (Total Alkalinity). Converted to dKH automatically. Ideal: 3&ndash;8 dKH (54&ndash;143 ppm).')) +
    fgh('Notes', '<input type="text" name="notes" placeholder="Optional notes">', '') +
    '</div>' +
    '<div style="margin:8px 0 10px">' +
    '<button id="wlog_adv_btn" type="button" class="btn bg bs" style="font-size:12px" onclick="tog_wlog_adv()">' +
    (wlog_adv ? '&#x25BC;' : '&#x25B6;') + (salt ? ' Advanced Parameters (Ca, Mg, Phosphate, TDS)' : ' Advanced Parameters (Ca, Mg, Phosphate, TDS &mdash; optional)') + '</button>' +
    '</div>' +
    '<div id="wlog_ca_mg_wrap" style="display:' + (wlog_adv ? '' : 'none') + ';margin-bottom:10px">' +
    '<div class="frow">' +
    fgh((salt ? 'Calcium (ppm)' : 'Calcium (ppm)'), '<input type="number" name="ca" step="0.1" placeholder="e.g. ' + (salt ? '420' : '40') + '">', (salt ? 'Target: 380&ndash;450 ppm. Drives coral skeleton growth.' : 'Ideal: 20&ndash;60 ppm. Test with BIONIX or similar Ca/Mg kit.')) +
    fgh('Magnesium (ppm)', '<input type="number" name="mg" step="0.1" placeholder="e.g. ' + (salt ? '1300' : '10') + '">', (salt ? 'Target: 1250&ndash;1350 ppm. High Mg stabilises alkalinity.' : 'Ideal: 5&ndash;20 ppm. Ca:Mg ratio should be 3:1 to 5:1.')) +
    '</div>' +
    '<div class="frow">' +
    fgh('Phosphate PO4 (ppm)', '<input type="number" name="phosphate" step="0.01" placeholder="e.g. ' + (salt ? '0.02' : '0.5') + '">', (salt ? (reef ? 'Reef target: &lt; 0.03 ppm (Hanna ULR checker recommended). Elevated PO4 bleaches corals.' : 'FOWLR target: &lt; 0.5 ppm.') : 'Ideal: 0.5&ndash;2 ppm for planted tanks. Very low (&lt;0.2 ppm) triggers green spot algae.')) +
    fgh('TDS (ppm)', '<input type="number" name="tds" step="1" placeholder="e.g. ' + (salt ? '35000' : '150') + '">', (salt ? 'Optional. TDS in saltwater is very high &mdash; use refractometer or digital probe for salinity instead.' : 'Crystal/caridina shrimp: 100&ndash;200 ppm. General community: 150&ndash;400 ppm.')) +
    '</div></div>' +
    '<button type="submit" class="btn bp">Save Reading</button></form></div>';
  var entries = get_water(tid);
  if (entries.length >= 2) {
    h += '<div class="card"><div class="ctitle" style="gap:10px">Trend ' +
      '<select id="cpsel" onchange="draw_chart(at(),this.value)">' +
      (salt ? '<option value="salinity">Salinity (ppt)</option>' : '') +
      (has_therm ? '<option value="temp_f">Temperature</option>' : '') +
      '<option value="ammonia">Ammonia TAN</option>' +
      '<option value="uia">Ammonia UIA</option>' +
      '<option value="nitrite">Nitrite</option><option value="nitrate">Nitrate</option>' +
      '<option value="ph">pH</option>' +
      (!salt ? '<option value="gh">Hardness</option>' : '') +
      '</select></div><div class="chart-wrap"><canvas id="wc"></canvas></div></div>';
  }
  if (entries.length) {
    var sorted = entries.slice().reverse();
    var has_salinity = salt && entries.some(function(e){ return e.salinity !== null && e.salinity !== undefined; });
    var has_ca_mg = entries.some(function(e){ return e.calcium !== null && e.calcium !== undefined; });
    var has_phosphate = entries.some(function(e){ return e.phosphate !== null && e.phosphate !== undefined; });
    var has_tds = entries.some(function(e){ return e.tds !== null && e.tds !== undefined; });
    var has_kh  = entries.some(function(e){ return e.kh  !== null && e.kh  !== undefined; });
    var has_uia = entries.some(function(e){ return calc_uia(e.ammonia, e.ph, e.temp_f) !== null; });
    h += '<div class="card"><div class="ctitle" style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px">History' +
      '<button class="btn bg bs" style="font-size:12px" onclick="export_wlog_csv(at())">&#x2193; Export CSV</button>' +
      '</div><div class="tw"><table>' +
      '<tr><th>Date</th>' + (has_therm ? '<th>Temp ' + t_lbl() + '</th>' : '') +
      (has_salinity ? '<th>Salinity</th>' : '') +
      '<th>NH3 TAN</th>' + (has_uia ? '<th>UIA</th>' : '') + '<th>NO2 (ppm)</th><th>NO3 (ppm)</th><th>pH</th>' +
      (!salt ? '<th>GH (dGH)</th><th>GH (ppm)</th>' : '') +
      (has_kh ? '<th>KH (' + (salt ? 'dKH' : 'dKH') + ')</th><th>KH (ppm)</th>' : '') +
      (has_ca_mg ? '<th>Ca (ppm)</th><th>Mg (ppm)</th>' : '') +
      (has_phosphate ? '<th>PO4 (ppm)</th>' : '') +
      (has_tds ? '<th>TDS (ppm)</th>' : '') +
      '<th>Notes</th><th></th></tr>';
    sorted.slice(0, 30).forEach(function(e, i) {
      var prev = sorted[i + 1];
      var td2 = d_t(e.temp_f);
      var pt = prev ? d_t(prev.temp_f) : null;
      var t_arr = wlog_arrow(td2, pt);
      var t_disp = td2 !== null ? td2 + t_arr : '&mdash;';
      var sal_disp = '';
      if (has_salinity) {
        var sval = e.salinity;
        var ssg = sval != null ? ppt_to_sg(sval) : null;
        sal_disp = sval != null ? ('<td>' + sval + ' ppt' + (ssg ? '<br><span style="font-size:10px;color:var(--muted)">' + ssg + ' SG</span>' : '') + '</td>') : '<td>&mdash;</td>';
      }
      h += '<tr><td>' + e.date + '</td>' +
           (has_therm ? '<td>' + t_disp + '</td>' : '') +
           (has_salinity ? sal_disp : '') +
           wlog_cell('ammonia', e.ammonia, prev ? prev.ammonia : null, tid) +
           (has_uia ? mk_uia_cell(e.ammonia, e.ph, e.temp_f, prev ? prev.ammonia : null, prev ? prev.ph : null, prev ? prev.temp_f : null) : '') +
           wlog_cell('nitrite', e.nitrite, prev ? prev.nitrite : null, tid) +
           wlog_cell('nitrate', e.nitrate, prev ? prev.nitrate : null, tid) +
           wlog_cell('ph', e.ph, prev ? prev.ph : null, tid) +
           (!salt ? wlog_cell('gh', e.gh, prev ? prev.gh : null, tid) : '') +
           (!salt ? wlog_cell('gh', e.gh != null ? Math.round(e.gh * 17.9) : null, prev && prev.gh != null ? Math.round(prev.gh * 17.9) : null, tid) : '') +
           (has_kh ? wlog_cell('kh', e.kh, prev ? prev.kh : null, tid) +
                     '<td>' + (e.kh != null ? Math.round(e.kh * 17.86) + wlog_arrow(e.kh, prev ? prev.kh : null) : '&mdash;') + '</td>' : '') +
           (has_ca_mg ? wlog_cell('calcium', e.calcium, prev ? prev.calcium : null, tid) + wlog_cell('magnesium', e.magnesium, prev ? prev.magnesium : null, tid) : '') +
           (has_phosphate ? '<td>' + (e.phosphate !== null && e.phosphate !== undefined ? e.phosphate + wlog_arrow(e.phosphate, prev ? prev.phosphate : null) : '&mdash;') + '</td>' : '') +
           (has_tds ? '<td>' + (e.tds !== null && e.tds !== undefined ? e.tds + wlog_arrow(e.tds, prev ? prev.tds : null) : '&mdash;') + '</td>' : '') +
           '<td>' + esc(e.notes) + '</td>' +
           '<td style="white-space:nowrap">' +
           '<button class="btn bg bs" style="margin-right:4px" data-id="' + e.id + '" onclick="do_edit_water(this.dataset.id)">&#x270E;</button>' +
           '<button class="btn bd bs" data-id="' + e.id + '" onclick="del_water(this.dataset.id);r_wlog()">&#x2715;</button>' +
           '</td></tr>';
    });
    h += '</table></div>';
    if (has_uia && entries.some(function(e){ return uia_temp_defaulted(e.temp_f) && calc_uia(e.ammonia, e.ph, null) !== null; })) {
      h += '<p style="font-size:11px;color:var(--muted);margin:6px 0 0"><sup>*25</sup> Temperature not logged &mdash; UIA calculated using 25&deg;C default. Add a Thermometer under Equipment &amp; Life for accurate values.</p>';
    }
    h += '</div>';
    if (salt) {
      h += '<div class="card"><div class="ctitle">Saltwater Ideal Ranges</div>' +
        '<div class="tw"><table>' +
        '<tr><th>Parameter</th><th style="color:var(--ok)">&#x2713; Ideal</th><th style="color:var(--warn)">&#x26A0; Caution</th><th style="color:var(--danger)">&#x2717; Danger</th></tr>' +
        '<tr><td>Salinity</td><td>33&ndash;36 ppt (1.022&ndash;1.026 SG)</td><td>30&ndash;33 or 36&ndash;38 ppt</td><td>&lt; 30 or &gt; 38 ppt</td></tr>' +
        '<tr><td>Ammonia TAN</td><td>0 ppm</td><td>0.01&ndash;0.25 ppm</td><td>&gt; 0.25 ppm</td></tr>' +
        '<tr><td>Nitrite (NO2)</td><td>0 ppm</td><td>0.01&ndash;0.25 ppm</td><td>&gt; 0.25 ppm</td></tr>' +
        (reef ? '<tr><td>Nitrate (NO3) &mdash; Reef</td><td>0&ndash;5 ppm</td><td>5&ndash;10 ppm</td><td>&gt; 10 ppm</td></tr>' :
                '<tr><td>Nitrate (NO3) &mdash; FOWLR</td><td>0&ndash;20 ppm</td><td>21&ndash;40 ppm</td><td>&gt; 40 ppm</td></tr>') +
        '<tr><td>pH</td><td>8.1&ndash;8.4</td><td>8.0&ndash;8.1 or 8.4&ndash;8.5</td><td>&lt; 8.0 or &gt; 8.5</td></tr>' +
        '<tr><td>Alkalinity (KH)</td><td>8&ndash;11 dKH (143&ndash;196 ppm)</td><td>7&ndash;8 or 11&ndash;13 dKH</td><td>&lt; 7 or &gt; 13 dKH</td></tr>' +
        '<tr><td>Calcium (Ca)</td><td>380&ndash;450 ppm</td><td>350&ndash;380 or 450&ndash;500 ppm</td><td>&lt; 350 or &gt; 500 ppm</td></tr>' +
        '<tr><td>Magnesium (Mg)</td><td>1250&ndash;1350 ppm</td><td>1150&ndash;1250 or 1350&ndash;1500 ppm</td><td>&lt; 1150 or &gt; 1500 ppm</td></tr>' +
        (reef ? '<tr><td>Phosphate (PO4) &mdash; Reef</td><td>&lt; 0.03 ppm</td><td>0.03&ndash;0.1 ppm</td><td>&gt; 0.1 ppm</td></tr>' :
                '<tr><td>Phosphate (PO4) &mdash; FOWLR</td><td>&lt; 0.5 ppm</td><td>0.5&ndash;1.0 ppm</td><td>&gt; 1.0 ppm</td></tr>') +
        '</table></div>' +
        '<p style="font-size:12px;color:var(--muted);margin:8px 0 0">Salinity measured with a calibrated refractometer or digital probe. Ca/Alk/Mg are critical for reef tanks &mdash; test at least weekly and supplement as needed.</p>' +
        '</div>';
    } else {
      h += '<div class="card"><div class="ctitle">Ideal Ranges</div>' +
        '<div class="tw"><table>' +
        '<tr><th>Parameter</th><th style="color:var(--ok)">&#x2713; Ideal</th><th style="color:var(--warn)">&#x26A0; Caution</th><th style="color:var(--danger)">&#x2717; Danger</th></tr>' +
        '<tr><td>Ammonia TAN (NH3+NH4)</td><td>0 ppm</td><td>0.01&ndash;0.25 ppm</td><td>&gt; 0.25 ppm</td></tr>' +
        '<tr><td>Ammonia UIA (toxic fraction)</td><td>0 ppm</td><td>0.01&ndash;0.05 ppm</td><td>&gt; 0.05 ppm</td></tr>' +
        '<tr><td>Nitrite (NO2)</td><td>0 ppm</td><td>0.01&ndash;0.25 ppm</td><td>&gt; 0.25 ppm</td></tr>' +
        '<tr><td>Nitrate (NO3)</td><td>0&ndash;20 ppm</td><td>21&ndash;40 ppm</td><td>&gt; 40 ppm</td></tr>' +
        '<tr><td>pH</td><td>6.5&ndash;7.5</td><td>6.0&ndash;6.4 or 7.6&ndash;8.0</td><td>&lt; 6.0 or &gt; 8.0</td></tr>' +
        '<tr><td>Hardness (GH)</td><td>71&ndash;215 ppm (4&ndash;12 dGH)</td><td>36&ndash;70 or 216&ndash;268 ppm</td><td>&lt; 36 or &gt; 268 ppm</td></tr>' +
        '<tr><td>Carbonate Hardness (KH)</td><td>54&ndash;143 ppm (3&ndash;8 dKH)</td><td>18&ndash;53 or 144&ndash;268 ppm</td><td>&lt; 18 ppm (&lt; 1 dKH) &mdash; pH crash risk</td></tr>' +
        '<tr><td>Calcium (Ca)</td><td>20&ndash;60 ppm</td><td>10&ndash;19 or 61&ndash;80 ppm</td><td>&lt; 10 or &gt; 80 ppm</td></tr>' +
        '<tr><td>Magnesium (Mg)</td><td>5&ndash;20 ppm</td><td>2&ndash;4 or 21&ndash;30 ppm</td><td>&lt; 2 or &gt; 30 ppm</td></tr>' +
        '<tr><td>Ca:Mg ratio</td><td>3:1 to 5:1</td><td>2:1 to 6:1</td><td>&lt; 2:1 or &gt; 6:1</td></tr>' +
        '</table></div>' +
        '<p style="font-size:12px;color:var(--muted);margin:8px 0 0">Temperature ideal range depends on your fish species &mdash; check the Compatibility tab. ' +
        'Calcium &amp; Magnesium ranges are for planted tanks and shrimp; fish-only tanks only need GH.</p>' +
        '</div>';
    }
  }
  var tank_wlog = d.tanks.find(function(t){ return t.id === tid; });
  if (tank_wlog && tank_wlog.show_feed_log) {
    var feed_hist = d.feeding.filter(function(x){return x.tank_id===tid;})
      .sort(function(a,b){return b.ts-a.ts;}).slice(0,30);
    h += '<div class="card"><div class="ctitle">Feeding Log <button class="btn bp bs" onclick="open_feed_modal(at())">+ Log Feeding</button></div>';
    if (feed_hist.length) {
      h += '<div class="tw"><table><tr><th>Date</th><th>Food Type</th><th>Amount</th><th>Notes</th><th></th></tr>';
      feed_hist.forEach(function(f) {
        h += '<tr><td>' + f.date + '</td><td>' + esc(f.food_type||'—') + '</td><td>' + esc(f.amt||'—') + '</td>' +
             '<td>' + esc(f.notes||'') + '</td>' +
             '<td><button class="btn bd bs" data-id="' + f.id + '" onclick="del_feeding(this.dataset.id)">&#x2715;</button></td></tr>';
      });
      h += '</table></div>';
    } else h += '<p class="emsg">No feedings logged yet.</p>';
    h += '</div>';
  }
  var treat_hist = d.treatment_log.filter(function(x){ return x.tank_id === tid; }).sort(function(a,b){ return b.date.localeCompare(a.date); });
  if (treat_hist.length) {
    h += '<div class="card"><div class="ctitle">Treatment Log <button class="btn bp bs" onclick="open_treat_modal(at(),&#39;&#39;)">+ Log Treatment</button></div>';
    h += '<div class="tw"><table><tr><th>Date</th><th>Disease</th><th>Medication</th><th>Dosage</th><th>Days</th><th>Status</th><th>Notes</th><th></th></tr>';
    treat_hist.forEach(function(t) {
      var status_color = t.status === 'Resolved' ? 'pok' : t.status === 'Active' ? 'pwarn' : t.status === 'Worsened' ? 'pdanger' : 'pmuted';
      h += '<tr><td>' + t.date + '</td><td>' + esc(t.disease||'—') + '</td><td>' + esc(t.medication||'—') + '</td>' +
           '<td>' + esc(t.dosage||'—') + '</td><td>' + (t.duration_days||'—') + '</td>' +
           '<td><span class="pill ' + status_color + '">' + esc(t.status||'Active') + '</span></td>' +
           '<td>' + esc(t.notes||'') + '</td>' +
           '<td><button class="btn bd bs" data-id="' + t.id + '" onclick="del_treatment_log(this.dataset.id)">&#x2715;</button></td></tr>';
    });
    h += '</table></div>';
    h += '</div>';
  }
  el.innerHTML = h;
  if (entries.length >= 2) draw_chart(tid, 'temp_f');
}
function export_wlog_csv(tid) {
  var d = ld();
  var tank = d.tanks.find(function(t){ return t.id === tid; });
  var entries = get_water(tid);
  if (!entries.length) return;
  var sorted = entries.slice().sort(function(a, b){ return a.date < b.date ? -1 : a.date > b.date ? 1 : 0; });
  var has_therm = d.equip.some(function(e){ return e.tank_id === tid && e.type === 'Thermometer'; });
  var has_ca_mg = entries.some(function(e){ return e.calcium !== null && e.calcium !== undefined; });
  var has_phosphate = entries.some(function(e){ return e.phosphate !== null && e.phosphate !== undefined; });
  var has_tds = entries.some(function(e){ return e.tds !== null && e.tds !== undefined; });
  var has_kh_csv = entries.some(function(e){ return e.kh !== null && e.kh !== undefined; });
  var has_uia = entries.some(function(e){ return calc_uia(e.ammonia, e.ph, e.temp_f) !== null; });
  var use_c = get_pref().temp === 'C';
  var cols = ['Date'];
  if (has_therm) cols.push('Temp (' + (use_c ? 'C' : 'F') + ')');
  cols.push('NH3 TAN (ppm)');
  if (has_uia) cols.push('UIA (ppm)');
  cols.push('NO2 (ppm)', 'NO3 (ppm)', 'pH', 'GH (dGH)', 'GH (ppm)');
  if (has_kh_csv) cols.push('KH (dKH)', 'KH (ppm)');
  if (has_ca_mg) cols.push('Ca (ppm)', 'Mg (ppm)');
  if (has_phosphate) cols.push('PO4 (ppm)');
  if (has_tds) cols.push('TDS (ppm)');
  cols.push('Notes');
  var rows = [cols.join(',')];
  sorted.forEach(function(e) {
    var temp_disp = '';
    if (has_therm) {
      var tv = d_t(e.temp_f);
      temp_disp = tv !== null ? String(tv) : '';
    }
    var uia_disp = '';
    if (has_uia) {
      var uv = calc_uia(e.ammonia, e.ph, e.temp_f);
      uia_disp = uv !== null ? String(uv) : '';
    }
    var gh_ppm = e.gh != null ? String(Math.round(e.gh * 17.9)) : '';
    var row = [csv_val(e.date)];
    if (has_therm) row.push(csv_val(temp_disp));
    row.push(csv_val(e.ammonia !== null && e.ammonia !== undefined ? e.ammonia : ''));
    if (has_uia) row.push(csv_val(uia_disp));
    row.push(csv_val(e.nitrite !== null && e.nitrite !== undefined ? e.nitrite : ''), csv_val(e.nitrate !== null && e.nitrate !== undefined ? e.nitrate : ''), csv_val(e.ph !== null && e.ph !== undefined ? e.ph : ''), csv_val(e.gh !== null && e.gh !== undefined ? e.gh : ''), csv_val(gh_ppm));
    if (has_kh_csv) row.push(csv_val(e.kh !== null && e.kh !== undefined ? Math.round(e.kh * 10) / 10 : ''), csv_val(e.kh !== null && e.kh !== undefined ? Math.round(e.kh * 17.86) : ''));
    if (has_ca_mg) row.push(csv_val(e.calcium !== null && e.calcium !== undefined ? e.calcium : ''), csv_val(e.magnesium !== null && e.magnesium !== undefined ? e.magnesium : ''));
    if (has_phosphate) row.push(csv_val(e.phosphate !== null && e.phosphate !== undefined ? e.phosphate : ''));
    if (has_tds) row.push(csv_val(e.tds !== null && e.tds !== undefined ? e.tds : ''));
    row.push(csv_val(e.notes || ''));
    rows.push(row.join(','));
  });
  var tank_name = tank ? tank.name.replace(/[^a-z0-9_\-]/gi, '_') : 'tank';
  var blob = new Blob([rows.join(String.fromCharCode(13, 10))], {type: 'text/csv'});
  var url = URL.createObjectURL(blob);
  var a = document.createElement('a');
  a.href = url; a.download = 'water_log_' + tank_name + '.csv';
  document.body.appendChild(a); a.click();
  document.body.removeChild(a); URL.revokeObjectURL(url);
}
function csv_val(v) {
  if (v === null || v === undefined) return '';
  var s = String(v);
  if (s.indexOf(',') !== -1 || s.indexOf('"') !== -1) return '"' + s.replace(/"/g, '""') + '"';
  return s;
}
function dl_csv(rows, filename) {
  var blob = new Blob([rows.join(String.fromCharCode(13, 10))], {type:'text/csv'});
  var url = URL.createObjectURL(blob);
  var a = document.createElement('a');
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click();
  document.body.removeChild(a); URL.revokeObjectURL(url);
}
function export_maint_csv(tid) {
  var d = ld();
  var tank = d.tanks.find(function(t){ return t.id === tid; });
  var entries = (d.maint_log||[]).filter(function(e){ return e.tank_id === tid; });
  if (!entries.length) { alert('No maintenance log entries for this tank.'); return; }
  var tank_map = {}; d.tanks.forEach(function(t){ tank_map[t.id] = t.name; });
  var sorted = entries.slice().sort(function(a,b){ return a.date < b.date ? -1 : a.date > b.date ? 1 : 0; });
  var rows = [['Date','Tank','Task Type','Task Name','Notes','Skipped'].join(',')];
  sorted.forEach(function(e) {
    rows.push([csv_val(e.date), csv_val(tank_map[e.tank_id]||''), csv_val(e.task_type||''), csv_val(e.task_name||''), csv_val(e.notes||''), csv_val(e.skipped ? 'Yes' : 'No')].join(','));
  });
  var tank_name = tank ? tank.name.replace(/[^a-z0-9_\-]/gi, '_') : 'tank';
  dl_csv(rows, 'maint_log_' + tank_name + '.csv');
}
function export_stock_csv(tid) {
  var d = ld();
  var tank = d.tanks.find(function(t){ return t.id === tid; });
  var entries = (d.stock||[]).filter(function(e){ return e.tank_id === tid; });
  if (!entries.length) { alert('No livestock entries for this tank.'); return; }
  var sp_all = get_sp(d);
  var rows = [['Tank','Species ID','Display Name','Qty','Male','Female','Added Date','Notes'].join(',')];
  entries.forEach(function(e) {
    var sp_name = sp_all[e.species_id] ? sp_all[e.species_id].name : e.species_id;
    rows.push([csv_val(tank ? tank.name : ''), csv_val(sp_name), csv_val(e.display_name||''), csv_val(e.qty||1), csv_val(e.male!==undefined?e.male:''), csv_val(e.female!==undefined?e.female:''), csv_val(e.added_date||''), csv_val(e.notes||'')].join(','));
  });
  var tank_name = tank ? tank.name.replace(/[^a-z0-9_\-]/gi, '_') : 'tank';
  dl_csv(rows, 'stock_' + tank_name + '.csv');
}
async function share_tank_snap() {
  var d = ld(), tid = at();
  var tank = d.tanks.find(function(t){ return t.id === tid; });
  if (!tank) return;
  var lr = last_r(tid);
  var stock_entries = (d.stock||[]).filter(function(s){ return s.tank_id === tid && !s.preview; });
  var plant_entries = (d.plants||[]).filter(function(p){ return p.tank_id === tid; });
  var sp_all = get_sp(d);
  var stock_snap = stock_entries.map(function(s){ return {name:(sp_all[s.species_id]?sp_all[s.species_id].name:s.species_id), display_name:s.display_name||'', qty:s.qty||1, notes:s.notes||''}; });
  var plant_snap = plant_entries.map(function(p){ return {name:p.name||p.species||p.id, qty:p.qty||1}; });
  var water_last = lr ? {date:lr.date, ammonia:lr.ammonia, nitrite:lr.nitrite, nitrate:lr.nitrate, ph:lr.ph} : null;
  var payload = {tank:{name:tank.name, type:tank.tank_type, gallons:tank.gallons}, stock:stock_snap, plants:plant_snap, water_last:water_last};
  var tok = localStorage.getItem('aq_token');
  om('<div class="mtitle">&#x1F517; Share Tank</div><div style="font-size:14px;color:var(--muted);margin-bottom:12px">Creating a shareable link&hellip;</div>');
  try {
    var r = await fetch('/api/tank/snapshot', {method:'POST', headers:{'Authorization':'Bearer '+tok,'Content-Type':'application/json'}, body:JSON.stringify(payload)});
    var res = await r.json();
    if (res.error) { om('<div class="mtitle">&#x1F517; Share Tank</div><div style="color:var(--danger)">' + res.error + '</div><div class="mact"><button class="btn bg" onclick="cm()">Close</button></div>'); return; }
    var full_url = location.origin + res.url;
    om('<div class="mtitle">&#x1F517; Share Tank</div>' +
      '<div style="font-size:13px;color:var(--muted);margin-bottom:8px">Your shareable link (expires in 30 days):</div>' +
      '<div style="display:flex;gap:6px;align-items:center">' +
      '<input id="snap_url" type="text" value="' + full_url + '" readonly style="flex:1;padding:8px;border:1px solid #dde3ea;border-radius:6px;font-size:13px;background:#f8fafc">' +
      '<button class="btn bp bs" onclick="navigator.clipboard.writeText(document.getElementById(\\'snap_url\\').value);this.textContent=\\'Copied!\\'" style="white-space:nowrap">Copy</button></div>' +
      '<div class="mact"><button class="btn bg" onclick="cm()">Close</button></div>');
  } catch(e) {
    om('<div class="mtitle">&#x1F517; Share Tank</div><div style="color:var(--danger)">Failed to create snapshot.</div><div class="mact"><button class="btn bg" onclick="cm()">Close</button></div>');
  }
}
var wlog_adv = false;
function tog_wlog_adv() {
  wlog_adv = !wlog_adv;
  var wrap = document.getElementById('wlog_ca_mg_wrap');
  if (wrap) wrap.style.display = wlog_adv ? '' : 'none';
  var btn = document.getElementById('wlog_adv_btn');
  if (btn) btn.innerHTML = (wlog_adv ? '&#x25BC;' : '&#x25B6;') + ' Advanced Parameters (Ca, Mg, Phosphate, TDS &mdash; optional)';
}
function sub_water(e) {
  e.preventDefault(); var f = e.target, tid = at();
  var salt = is_salt(tid);
  var ca = f.ca ? f.ca.value : '';
  var mg = f.mg ? f.mg.value : '';
  var gh_ppm = (!salt && f.gh) ? pn(f.gh.value) : null;
  var gh_dgh = gh_ppm !== null ? Math.round(gh_ppm / 17.9 * 100) / 100 : '';
  var kh_ppm = f.kh && f.kh.value !== '' ? pn(f.kh.value) : null;
  var kh_dkh = kh_ppm !== null ? Math.round(kh_ppm / 17.86 * 100) / 100 : null;
  var salinity_ppt = null;
  if (salt && f.salinity_val && f.salinity_val.value !== '') {
    var sal_v = pn(f.salinity_val.value);
    salinity_ppt = (f.salinity_unit && f.salinity_unit.value === 'sg') ? sg_to_ppt(sal_v) : sal_v;
  }
  add_water(tid, f.date.value, f.tf ? inp_t(f.tf.value) : null, f.nh3.value, f.no2.value, f.no3.value, f.ph.value, gh_dgh, f.notes.value, ca, mg, f.phosphate ? f.phosphate.value : '', f.tds ? f.tds.value : '', kh_dkh, f.co2_on ? f.co2_on.checked : null, salinity_ppt);
  r_wlog();
}
function do_edit_water(id) {
  var d = ld();
  var e = d.water.find(function(x){ return x.id === id; });
  if (!e) return;
  var tid = e.tank_id;
  var salt = is_salt(tid);
  var has_therm = d.equip.some(function(eq){ return eq.tank_id === tid && eq.type === 'Thermometer'; });
  var gh_ppm_val = e.gh != null ? Math.round(e.gh * 17.9) : '';
  var kh_ppm_val = e.kh != null ? Math.round(e.kh * 17.86) : '';
  var temp_disp  = e.temp_f != null ? d_t(e.temp_f) : '';
  var fv = function(v){ return v != null ? v : ''; };
  var has_co2_eq_e = !salt && d.equip.some(function(eq){ return eq.tank_id === tid && eq.type === 'CO2 System'; });
  var sal_ppt_val = e.salinity != null ? e.salinity : '';
  om('<div class="mtitle">Edit Water Reading</div>' +
    '<form data-eid="' + id + '" onsubmit="sub_edit_water(event,this.dataset.eid)">' +
    (has_co2_eq_e ? '<div style="background:#e8f4fb;border-radius:6px;padding:8px 12px;margin-bottom:10px;font-size:13px">' +
      '<label style="display:flex;align-items:center;gap:8px;cursor:pointer">' +
      '<input type="checkbox" name="co2_on" value="1"' + (e.co2_on === true ? ' checked' : '') + ' style="width:16px;height:16px"> ' +
      '<span><strong>CO2 was running</strong> when this sample was taken</span></label></div>' : '') +
    '<div class="frow">' +
    fgh('Date', '<input type="date" name="date" value="' + e.date + '" required>', '') +
    (has_therm ? fgh('Temperature (' + t_lbl() + ')', '<input type="number" name="tf" step="0.1" value="' + temp_disp + '">', '') : '') +
    (salt ? fgh('Salinity (ppt)', '<input type="number" name="salinity_val" step="0.1" value="' + sal_ppt_val + '">', 'Stored in ppt. Convert SG to ppt manually if needed.') : '') +
    fgh('Ammonia TAN (ppm)', '<input type="number" name="nh3" step="0.01" value="' + fv(e.ammonia) + '">', '') +
    fgh('Nitrite (ppm)',     '<input type="number" name="no2" step="0.01" value="' + fv(e.nitrite) + '">', '') +
    '</div><div class="frow">' +
    fgh('Nitrate (ppm)', '<input type="number" name="no3" step="0.1"  value="' + fv(e.nitrate) + '">', '') +
    fgh('pH',            '<input type="number" name="ph"  step="0.01" value="' + fv(e.ph) + '">', '') +
    (!salt ? fgh('Hardness GH (ppm)', '<input type="number" name="gh" step="1" value="' + gh_ppm_val + '">', 'Value in ppm — converted to dGH on save') : '') +
    fgh('Carbonate Hardness KH (ppm)', '<input type="number" name="kh" step="1" value="' + kh_ppm_val + '">', 'Value in ppm — converted to dKH on save') +
    fgh('Phosphate PO4 (ppm)', '<input type="number" name="phosphate" step="0.01" value="' + fv(e.phosphate) + '">', 'Optional') +
    fgh('TDS (ppm)', '<input type="number" name="tds" step="1" value="' + fv(e.tds) + '">', 'Optional') +
    fgh('Notes', '<input type="text" name="notes" value="' + esc(e.notes || '') + '">', '') +
    '</div><div class="frow">' +
    fgh('Calcium (ppm)',   '<input type="number" name="ca" step="0.1" value="' + fv(e.calcium) + '">', 'Optional') +
    fgh('Magnesium (ppm)', '<input type="number" name="mg" step="0.1" value="' + fv(e.magnesium) + '">', 'Optional') +
    '</div>' +
    '<div class="mact"><button type="button" class="btn bg" onclick="cm()">Cancel</button><button type="submit" class="btn bp">Save Changes</button></div>' +
    '</form>');
}
function sub_edit_water(e, id) {
  e.preventDefault();
  var f = e.target;
  var d = ld();
  var idx = -1;
  for (var i = 0; i < d.water.length; i++) { if (d.water[i].id === id) { idx = i; break; } }
  if (idx === -1) return;
  var tid = d.water[idx].tank_id;
  var salt = is_salt(tid);
  var has_therm = d.equip.some(function(eq){ return eq.tank_id === tid && eq.type === 'Thermometer'; });
  var gh_ppm = (!salt && f.gh && f.gh.value !== '') ? pn(f.gh.value) : null;
  var gh_dgh = gh_ppm !== null ? Math.round(gh_ppm / 17.9 * 100) / 100 : null;
  var kh_ppm_e = f.kh && f.kh.value !== '' ? pn(f.kh.value) : null;
  var kh_dkh_e = kh_ppm_e !== null ? Math.round(kh_ppm_e / 17.86 * 100) / 100 : null;
  var salinity_ppt = null;
  if (salt && f.salinity_val && f.salinity_val.value !== '') {
    salinity_ppt = pn(f.salinity_val.value);
  }
  d.water[idx] = {
    id: id, tank_id: tid,
    date:      f.date.value,
    temp_f:    has_therm && f.tf && f.tf.value !== '' ? inp_t(f.tf.value) : d.water[idx].temp_f,
    ammonia:   pn(f.nh3.value),
    nitrite:   pn(f.no2.value),
    nitrate:   pn(f.no3.value),
    ph:        pn(f.ph.value),
    gh:        gh_dgh,
    kh:        kh_dkh_e,
    notes:     f.notes.value || '',
    calcium:   f.ca && f.ca.value !== '' ? pn(f.ca.value) : null,
    magnesium: f.mg && f.mg.value !== '' ? pn(f.mg.value) : null,
    phosphate: f.phosphate && f.phosphate.value !== '' ? pn(f.phosphate.value) : null,
    tds:       f.tds && f.tds.value !== '' ? pn(f.tds.value) : null,
    co2_on:    f.co2_on ? (f.co2_on.checked ? true : null) : null,
    salinity:  salinity_ppt
  };
  sv(d); cm(); r_wlog(); r_dash();
}

// ===== MAINTENANCE =====
async function r_maint() {
  var tid = at(), d = ld(), el = document.getElementById('p-maint');
  if (!d.tanks.find(function(t){return t.id===tid;})) { el.innerHTML = no_tank(); return; }
  var td = today_str();
  var salt = is_salt(tid);
  check_reservoir_auto_dose();
  d = ld(); // reload in case auto-dose just wrote new log entries
  var existing_types = d.tasks.filter(function(x){ return x.tank_id === tid; }).map(function(t){ return t.type; });
  var _mcomp = await api_get('/api/calc/maint?tid=' + tid);
  var rec_tasks = _mcomp ? _mcomp.rec_tasks : [];
  var tank = d.tanks.find(function(t){ return t.id === tid; });
  var wc_sub_l = calc_substrate_liters(tid);
  var wc_sub_gal = wc_sub_l / 3.78541;
  var wc_eff_gal = Math.max((tank ? tank.gallons : 0) - wc_sub_gal, 0);
  var wc_eff_lbl = get_pref().vol === 'L' ? (Math.round(wc_eff_gal * 3.78541 * 10) / 10) + ' L' : (Math.round(wc_eff_gal * 10) / 10) + ' gal';
  var h = '';

  // Equipment service reminders
  var svc_items = d.equip.filter(function(e) {
    return e.tank_id === tid && e.config && e.config.svc_interval > 0;
  });
  if (svc_items.length) {
    h += '<div class="card"><div class="ctitle">Equipment Service</div>';
    svc_items.forEach(function(e) {
      var last = e.config.svc_last || '';
      var interval = e.config.svc_interval;
      var days_since = last ? Math.floor((Date.now() - new Date(last + 'T00:00:00').getTime()) / 86400000) : null;
      var days_til_svc = days_since !== null ? interval - days_since : null;
      var overdue = days_til_svc !== null && days_til_svc < 0;
      var due_soon = days_til_svc !== null && days_til_svc >= 0 && days_til_svc <= 3;
      var row_cls = overdue ? 'tover' : due_soon ? 'tsoon' : '';
      var status_txt = days_til_svc === null ? 'Never serviced'
        : overdue ? 'Overdue ' + Math.abs(days_til_svc) + 'd'
        : days_til_svc === 0 ? 'Due today'
        : 'In ' + days_til_svc + 'd';
      var status_col = overdue ? 'var(--danger)' : due_soon ? 'var(--warn)' : 'var(--ok)';
      h += '<div class="trow ' + row_cls + '" style="display:flex;align-items:center;justify-content:space-between;gap:8px;padding:8px 4px;border-bottom:1px solid #eee">' +
           '<div><strong>' + esc(e.name) + '</strong> <span style="color:var(--muted);font-size:12px">(' + esc(e.type) + ')</span>' +
           '<br><small style="color:var(--muted)">' + (last ? 'Last: ' + last : 'Never serviced') + ' &mdash; every ' + interval + ' days</small></div>' +
           '<div style="text-align:right;flex-shrink:0">' +
           '<div style="font-weight:700;color:' + status_col + '">' + status_txt + '</div>' +
           '<button class="btn bp bs" style="font-size:11px;margin-top:4px" data-eid="' + e.id + '" onclick="mark_equip_svc(this.dataset.eid)">Mark Done</button>' +
           '</div></div>';
    });
    h += '</div>';
  }

  // Recommended tasks card
  h += '<div class="card"><div class="ctitle">Recommended Schedule <span style="font-size:11px;font-weight:400;color:var(--muted);margin-left:6px">Based on your setup</span></div>';
  if (rec_tasks.length) {
    h += '<div class="tw"><table><tr><th>Task</th><th>Frequency</th><th>Why</th><th></th></tr>';
    rec_tasks.forEach(function(t) {
      var already = existing_types.indexOf(t.type) !== -1;
      h += '<tr><td><strong>' + esc(t.name) + '</strong></td>' +
           '<td style="white-space:nowrap">Every ' + t.freq + ' days</td>' +
           '<td style="font-size:12px;color:var(--muted)">' + esc(t.why) + '</td><td>';
      if (already) {
        h += '<span class="pill pok">&#x2713; Added</span>';
      } else {
        h += '<button class="btn bp bs" data-rtype="' + esc(t.type) + '" data-rname="' + esc(t.name) + '" data-rfreq="' + (t.freq||7) + '" data-rdow="' + esc(JSON.stringify(t.dow||null)) + '" onclick="add_rec_task(this.dataset.rtype,this.dataset.rname,this.dataset.rfreq,this.dataset.rdow)">+ Add</button>';
      }
      h += '</td></tr>';
    });
    h += '</table></div>';
  } else {
    h += '<p class="emsg">Add a tank with livestock to see personalized recommendations.</p>';
  }
  h += '</div>';

  // Low reservoir alerts — warn at ≤5 days, danger at ≤2 days
  var low_res = (d.reservoirs||[]).filter(function(r){
    if (r.tank_id !== tid) return false;
    var rem = reservoir_remaining(r);
    if (!rem) return false;
    return (rem.days_left != null && rem.days_left <= 5) || rem.pct <= 10;
  });
  if (low_res.length) {
    low_res.forEach(function(r) {
      var rem = reservoir_remaining(r);
      var is_danger = rem.days_left != null ? rem.days_left <= 2 : rem.pct <= 10;
      var bg = is_danger ? '#fff0f0' : '#fff8e6';
      var border = is_danger ? 'var(--danger)' : 'var(--warn)';
      var days_msg = rem.doses_left != null ? rem.doses_left + ' doses left' + (rem.days_left !== rem.doses_left ? ' (~' + rem.days_left + ' days)' : '') : rem.pct + '% remaining';
      h += '<div style="font-size:13px;padding:10px 12px;margin-bottom:8px;' +
           'background:' + bg + ';border-left:3px solid ' + border + ';border-radius:0 6px 6px 0">' +
           '<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">' +
           '<span style="flex:1">&#x26A0;&#xFE0F; <strong>' + esc(r.name) + '</strong> reservoir is running low &mdash; ' +
           rem.remaining_ml + ' ml (' + days_msg + '). Top up soon.</span>' +
           '<button class="btn bg bs" style="font-size:12px" data-id="' + r.id + '" onclick="do_topup_reservoir(this.dataset.id)">Top up</button>' +
           '</div></div>';
    });
  }

  // Automated dosing — reservoirs with a timer
  var auto_res = (d.reservoirs||[]).filter(function(r){return r.tank_id===tid && r.daily_dose_ml;});
  if (auto_res.length) {
    var now_ad = new Date();
    var cur_min_ad = now_ad.getHours() * 60 + now_ad.getMinutes();
    h += '<div class="card"><div class="ctitle">' + (salt ? 'Automated Additive Dosing' : 'Automated Dosing') + '</div>';
    auto_res.forEach(function(r) {
      var dosed = r.last_auto_dosed_date === td;
      var hh_a = r.timer_min != null ? Math.floor(r.timer_min/60) : null;
      var mm_a = r.timer_min != null ? r.timer_min%60 : null;
      var time_txt = hh_a !== null ? (hh_a>12?hh_a-12:(hh_a||12))+':'+(mm_a<10?'0'+mm_a:mm_a)+(hh_a<12?' AM':' PM') : '';
      var before_time = hh_a !== null && cur_min_ad < r.timer_min;
      var is_dose_day = !r.dose_dow || !r.dose_dow.length || r.dose_dow.indexOf(now_ad.getDay()) !== -1;
      var status_col = dosed ? 'var(--ok)' : !is_dose_day ? 'var(--muted)' : before_time ? 'var(--muted)' : 'var(--warn)';
      var status_txt = dosed ? '&#x2713; Dosed today' : !is_dose_day ? 'Not scheduled today' : (time_txt ? 'Due at ' + time_txt : 'No timer set');
      var rem = reservoir_remaining(r);
      var rem_txt = rem ? rem.remaining_ml + ' ml left' + (rem.doses_left != null ? ' (' + rem.doses_left + ' doses)' : '') : '';
      h += '<div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;padding:8px 0;border-bottom:1px solid #eee">' +
        '<div style="flex:1"><strong>' + esc(r.name) + '</strong>' +
        (time_txt ? '<span style="color:var(--muted);font-size:12px"> &mdash; ' + (r.timer_sec ? r.timer_sec + 's ' : '') + 'at ' + time_txt + '</span>' : '') +
        '<br><small style="color:var(--muted)">' + fmt_dose_sched(r) + (rem_txt ? ' &middot; ' + rem_txt : '') + '</small></div>' +
        '<span style="font-weight:600;font-size:13px;color:' + status_col + '">' + status_txt + '</span>' +
        (!dosed ? '<button class="btn bp bs" style="font-size:12px" data-id="' + r.id + '" onclick="do_log_res_dose(this.dataset.id)">Log Dose</button>' : '') +
        '</div>';
    });
    h += '</div>';
  }

  // Existing tasks
  var tasks = d.tasks.filter(function(x){return x.tank_id===tid;})
    .map(function(t){ return Object.assign({}, t, {days: days_til(t.next_due)}); })
    .sort(function(a,b){ return a.days - b.days; });
  if (tasks.length) {
    h += '<div class="card"><div class="ctitle">Your Schedule</div><div class="tw"><table>' +
      '<tr><th>Task</th><th>Type</th><th>Due</th><th>Last Done</th><th>Every</th><th></th></tr>';
    tasks.forEach(function(t) {
      var cls = ucls(t.days);
      var due = t.days < 0 ? ('Overdue ' + Math.abs(t.days) + 'd') : t.days === 0 ? 'Today' : ('In ' + t.days + 'd');
      var snooze_badge = t.snooze_fire_at ? ' <span style="font-size:10px;background:var(--accent);color:#fff;border-radius:4px;padding:1px 5px">Snoozed</span>' : '';
      h += '<tr class="trow ' + cls + '"><td><strong>' + esc(t.name) + '</strong>' + snooze_badge +
           (t.notes ? '<br><small style="color:var(--muted)">' + esc(t.notes) + '</small>' : '') +
           '</td><td>' + esc(t.type) + '</td>' +
           '<td><strong>' + due + '</strong><br><small style="color:var(--muted)">' + t.next_due + '</small></td>' +
           '<td>' + t.last_done + '</td><td>' + fmt_schedule(t) + '</td>' +
           '<td><div style="display:flex;flex-wrap:wrap;gap:4px">' +
           '<button class="btn bp bs" data-id="' + t.id + '" onclick="mark_done_prompt(this.dataset.id)">Done</button>' +
           (t.days <= 0 ? '<button class="btn bg bs" data-id="' + t.id + '" onclick="do_snooze_task(this.dataset.id)">Snooze</button>' : '') +
           '<button class="btn bg bs" title="Edit task" data-id="' + t.id + '" onclick="do_edit_task(this.dataset.id)">&#x270E;</button>' +
           '<button class="btn bg bs" title="Export to calendar (.ics)" data-id="' + t.id + '" onclick="export_task_ics(this.dataset.id)">&#x1F4C5;</button>' +
           '<button class="btn bd bs" data-id="' + t.id + '" onclick="del_task(this.dataset.id);r_maint()">&#x2715;</button>' +
           '</div></td></tr>';
    });
    h += '</table></div></div>';
  }

  // Add custom task form
  h += '<div class="card"><div class="ctitle">Add Custom Task</div>' +
    '<form id="mf" onsubmit="sub_task(event)">' +
    '<div class="frow">' +
    fg('Task Type', '<select name="type"><option>Water Change</option><option>Filter Clean</option><option>Gravel Vac</option><option>Glass Wipe</option><option>Pruning</option><option>Water Test</option><option>Other</option></select>') +
    fg('Task Name', '<input type="text" name="name" placeholder="e.g. 25% water change" required>') +
    fg('Last Done', '<input type="date" name="last" value="' + td + '" required>') +
    '</div>' +
    fg('Repeat every', '<div style="display:flex;align-items:center;gap:6px"><input type="number" name="freq" value="7" min="1" style="width:80px"> days</div>') +
    fg('Notes', '<input type="text" name="notes" placeholder="Optional">') +
    '<div class="frow">' +
    fg('Remind me', '<select name="notify"><option value="on_day">On due date</option><option value="1_day_before">1 day before</option><option value="2_days_before">2 days before</option><option value="none">No reminder</option></select>') +
    fg('At time', '<select name="notify_hour">' + mk_time_opts(480) + '</select>') +
    '</div>' +
    '<button type="submit" class="btn bp" style="margin-top:8px">Add Task</button></form></div>';

  // Maintenance Logs — calendar view
  var cal_ml = (d.maint_log || []).filter(function(x){ return x.tank_id === tid; });
  var now_dt = new Date();
  var cy = _cal_year !== null ? _cal_year : now_dt.getFullYear();
  var cmv = _cal_month !== null ? _cal_month : now_dt.getMonth();
  var mm = cmv + 1;
  var mm_pad = mm < 10 ? '0' + mm : '' + mm;
  var month_names_c = ['January','February','March','April','May','June','July','August','September','October','November','December'];
  var day_names_c = ['Sun','Mon','Tue','Wed','Thu','Fri','Sat'];
  var cal_by_date = {};
  cal_ml.forEach(function(e) { if (!cal_by_date[e.date]) cal_by_date[e.date] = []; cal_by_date[e.date].push(e); });
  var today_s = today_str();
  var first_dow = new Date(cy, cmv, 1).getDay();
  var days_in_mon = new Date(cy, cmv + 1, 0).getDate();

  h += '<div class="card"><div class="ctitle">Logs <button class="btn bp bs" onclick="do_add_mlog()">+ Log Activity</button></div>';
  h += '<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px">';
  h += '<button class="btn bg" onclick="cal_nav(-1)" style="padding:4px 14px;font-size:18px;line-height:1">&lsaquo;</button>';
  h += '<span style="font-weight:600;font-size:15px">' + month_names_c[cmv] + ' ' + cy + '</span>';
  h += '<button class="btn bg" onclick="cal_nav(1)" style="padding:4px 14px;font-size:18px;line-height:1">&rsaquo;</button>';
  h += '</div>';
  h += '<div style="display:grid;grid-template-columns:repeat(7,1fr);gap:2px;margin-bottom:2px">';
  day_names_c.forEach(function(dn) {
    h += '<div style="text-align:center;font-size:10px;font-weight:700;color:var(--muted);padding:2px 0">' + dn + '</div>';
  });
  h += '</div>';
  h += '<div style="display:grid;grid-template-columns:repeat(7,1fr);gap:3px">';
  for (var pad_i = 0; pad_i < first_dow; pad_i++) h += '<div></div>';
  for (var day_i = 1; day_i <= days_in_mon; day_i++) {
    var dd_pad = day_i < 10 ? '0' + day_i : '' + day_i;
    var ds = cy + '-' + mm_pad + '-' + dd_pad;
    var day_entries = cal_by_date[ds] || [];
    var is_today = ds === today_s;
    var has_entries = day_entries.length > 0;
    var cell_style = 'min-height:54px;border-radius:6px;padding:4px;box-sizing:border-box;' +
      (is_today ? 'background:#e8f0fe;border:1.5px solid #4a90e2;' : has_entries ? 'background:#f8f9fa;border:1px solid #e0e0e0;' : 'border:1px solid #f0f0f0;') +
      (has_entries ? 'cursor:pointer;' : '');
    h += '<div style="' + cell_style + '"' + (has_entries ? ' data-ds="' + ds + '" onclick="show_cal_day(this.dataset.ds)"' : '') + '>';
    h += '<div style="font-size:11px;font-weight:' + (is_today ? '700' : '400') + ';color:' + (is_today ? '#4a90e2' : 'var(--txt)') + '">' + day_i + '</div>';
    if (has_entries) {
      var shown_e = day_entries.slice(0, 4);
      var extra_e = day_entries.length - shown_e.length;
      h += '<div style="display:flex;flex-wrap:wrap;gap:2px;margin-top:3px">';
      shown_e.forEach(function(e) {
        if (e.skipped) {
          h += '<span style="width:7px;height:7px;border-radius:50%;border:1.5px solid #bbb;background:transparent;display:block"></span>';
        } else {
          h += '<span style="width:7px;height:7px;border-radius:50%;background:' + mlog_color(e.task_type) + ';display:block"></span>';
        }
      });
      if (extra_e > 0) h += '<span style="font-size:9px;color:var(--muted);line-height:9px">+' + extra_e + '</span>';
      h += '</div>';
    }
    h += '</div>';
  }
  h += '</div>';
  var type_seen = {};
  cal_ml.forEach(function(e) { if (e.task_type) type_seen[e.task_type] = true; });
  var legend_types = Object.keys(type_seen);
  if (legend_types.length) {
    h += '<div style="display:flex;flex-wrap:wrap;gap:8px 14px;margin-top:10px;padding-top:8px;border-top:1px solid #f0f0f0">';
    legend_types.forEach(function(tp) {
      h += '<span style="display:flex;align-items:center;gap:4px;font-size:11px;color:var(--muted)">' +
        '<span style="width:8px;height:8px;border-radius:50%;background:' + mlog_color(tp) + ';display:inline-block"></span>' +
        esc(tp) + '</span>';
    });
    h += '</div>';
  }
  if (!cal_ml.length) h += '<p class="emsg" style="margin-top:10px">No logs yet. Mark a task done or tap + Log Activity.</p>';
  h += '<div id="cal_detail" style="margin-top:8px"></div>';
  h += '</div>';

  el.innerHTML = h;
  if (_cal_sel) show_cal_day(_cal_sel);
}
function calc_wc() {
  var pct_el = document.getElementById('wc_pct');
  var res_el = document.getElementById('wc_result');
  if (!pct_el || !res_el) return;
  var d = ld(), tid = at(), tank = d.tanks.find(function(t){ return t.id === tid; });
  if (!tank) return;
  var pct = parseFloat(pct_el.value) || 25;
  var sub_l = calc_substrate_liters(tid);
  var sub_gal = sub_l / 3.78541;
  var eff_gal = Math.max((tank.gallons || 0) - sub_gal, 0);
  var gal = Math.round(eff_gal * pct / 100 * 10) / 10;
  var lit = Math.round(gal * 3.78541 * 10) / 10;
  var primary = get_pref().vol === 'L' ? lit + ' L' : gal + ' gal';
  var secondary = get_pref().vol === 'L' ? gal + ' gal' : lit + ' L';
  res_el.innerHTML = 'Remove <strong>' + primary + '</strong> (' + secondary + ') &mdash; treat replacement water with dechlorinator before adding.';
}
function calc_dose() {
  var prod_el = document.getElementById('dose_prod');
  var vol_el  = document.getElementById('dose_vol');
  var res_el  = document.getElementById('dose_result');
  if (!prod_el || !vol_el || !res_el) return;
  var vol = parseFloat(vol_el.value) || 0;
  if (vol <= 0) { res_el.innerHTML = ''; return; }
  var vol_l = get_pref().vol === 'L' ? vol : vol * 3.78541;
  // Fertilizer products from presets
  if (prod_el.value.slice(0, 5) === 'fert_') {
    var fk = prod_el.value.slice(5);
    var fp = _fert[fk];
    if (!fp || !fp.ml_per_gal) { res_el.innerHTML = ''; return; }
    var ml = vol_l * (fp.ml_per_gal / 3.78541);
    var dose_str = (Math.round(ml * 10) / 10) + ' ml' + (ml < 0.5 ? ' &mdash; use a syringe' : '');
    res_el.innerHTML = 'Add <strong>' + dose_str + '</strong> of ' + fp.name + ' for ' + vol + ' ' + v_lbl() + '.' +
      '<br><span style="color:var(--muted);font-size:12px">' + fp.note + '</span>';
    return;
  }
  var prods = {
    prime:   {name:'Seachem Prime',              ml_per_l:5/200,   unit:'ml',  note:'Also detoxifies ammonia and nitrite. For emergency ammonia spike, use 5x dose.'},
    safe:    {name:'Seachem Safe',                mg_per_l:0.5,     unit:'mg',  note:'Dry powder — weigh carefully; 1 g treats 2 L.'},
    aquasafe:{name:'Tetra AquaSafe / API StressCoat', ml_per_l:5/40, unit:'ml', note:'Also adds slime coat protection.'},
    generic: {name:'Generic dechlorinator',       ml_per_l:5/40,   unit:'ml',  note:'Verify your product label — rates vary by brand.'},
    aq_salt: {name:'Aquarium salt (tonic)',        tsp_per_l:1/10,  unit:'tsp', note:'Non-iodised salt only. Skip for scaleless fish (loaches, cories, plecos).'},
    epsom:   {name:'Epsom salt',                  tsp_per_l:1/40,  unit:'tsp', note:'Reduces fluid retention. Useful for bloat and dropsy.'}
  };
  var p = prods[prod_el.value];
  if (!p) { res_el.innerHTML = ''; return; }
  var dose_str;
  if (p.unit === 'ml') {
    var ml = vol_l * p.ml_per_l;
    dose_str = (Math.round(ml * 10) / 10) + ' ml' + (ml < 0.5 ? ' &mdash; use a syringe' : '');
  } else if (p.unit === 'mg') {
    var mg = vol_l * p.mg_per_l;
    dose_str = Math.round(mg) + ' mg' + (mg >= 1000 ? ' (' + (Math.round(mg / 100) / 10) + ' g)' : '');
  } else {
    var tsp = vol_l * p.tsp_per_l;
    dose_str = (Math.round(tsp * 100) / 100) + ' tsp' + (tsp < 0.25 ? ' (' + (Math.round(tsp * 4929) / 1000) + ' ml)' : '');
  }
  res_el.innerHTML = 'Add <strong>' + dose_str + '</strong> of ' + p.name + ' for ' + vol + ' ' + v_lbl() + '.' +
    '<br><span style="color:var(--muted);font-size:12px">' + p.note + '</span>';
}
function calc_gh() {
  var cur_el = document.getElementById('gh_cur');
  var tgt_el = document.getElementById('gh_tgt');
  var vol_el = document.getElementById('gh_vol');
  var res_el = document.getElementById('gh_result');
  if (!res_el) return;
  var cur = parseFloat(cur_el && cur_el.value);
  var tgt = parseFloat(tgt_el && tgt_el.value);
  var vol = parseFloat(vol_el && vol_el.value);
  if (isNaN(cur) || isNaN(tgt) || isNaN(vol) || vol <= 0) { res_el.innerHTML = ''; return; }
  if (tgt <= cur) { res_el.innerHTML = '<span style="color:var(--muted)">Target is already met &mdash; no Equilibrium needed.</span>'; return; }
  var vol_l = get_pref().vol === 'L' ? vol : vol * 3.78541;
  var need = tgt - cur;
  var eq_g_total = Math.round(need * vol_l * 0.0667 * 10) / 10;
  var eq_tsp_total = Math.round(eq_g_total / 5.3 * 10) / 10;
  var max_per_day = 2;
  var sessions = need > max_per_day ? Math.ceil(need / max_per_day) : 1;
  var msg = '';
  if (need > 3) {
    msg += '<div style="background:#fff8e1;border-left:3px solid #f9a825;padding:8px 10px;border-radius:4px;margin-bottom:10px;font-size:12px">';
    msg += '<strong>Fish safety warning:</strong> A jump of ' + need + ' dGH is large. Sudden GH spikes cause osmotic stress &mdash; fish lose the ability to regulate fluid balance, which can be fatal. Do not add the full amount at once.';
    msg += '</div>';
  }
  msg += 'Total needed: <strong>' + eq_g_total + ' g (~' + eq_tsp_total + ' tsp) of Seachem Equilibrium</strong> to go from ' + cur + ' &rarr; ' + tgt + ' dGH.';
  if (sessions > 1) {
    msg += '<br><br><strong>Spread over ' + sessions + ' days</strong> (max 2 dGH per day):';
    msg += '<div style="margin-top:6px;display:grid;grid-template-columns:auto 1fr;gap:3px 12px;font-size:12px">';
    var remaining_dgh = need;
    for (var i = 0; i < sessions; i++) {
      var day_dgh = Math.min(max_per_day, remaining_dgh);
      var day_g   = Math.round(day_dgh * vol_l * 0.0667 * 10) / 10;
      var day_tsp = Math.round(day_g / 5.3 * 10) / 10;
      var from_dgh = Math.round((cur + i * max_per_day) * 10) / 10;
      var to_dgh   = Math.round((from_dgh + day_dgh) * 10) / 10;
      msg += '<span style="color:var(--muted)">Day ' + (i+1) + '</span>';
      msg += '<span>' + day_g + ' g (' + day_tsp + ' tsp) &mdash; ' + from_dgh + ' &rarr; ' + to_dgh + ' dGH. Retest before next dose.</span>';
      remaining_dgh -= day_dgh;
    }
    msg += '</div>';
    if (need > 3) msg += '<div style="font-size:12px;margin-top:8px;color:var(--muted)">Ideally do each dose during a partial water change &mdash; the dilution softens the transition for fish.</div>';
  }
  msg += '<div style="font-size:12px;color:var(--muted);margin-top:8px">Dissolve each dose in a cup of tank water first, then pour in slowly near the filter outlet.</div>';
  res_el.innerHTML = msg;
}
function calc_kh() {
  var cur_el = document.getElementById('kh_cur');
  var tgt_el = document.getElementById('kh_tgt');
  var vol_el = document.getElementById('kh_vol');
  var res_el = document.getElementById('kh_result');
  if (!res_el) return;
  var cur = parseFloat(cur_el && cur_el.value);
  var tgt = parseFloat(tgt_el && tgt_el.value);
  var vol = parseFloat(vol_el && vol_el.value);
  if (isNaN(cur) || isNaN(tgt) || isNaN(vol) || vol <= 0) { res_el.innerHTML = ''; return; }
  if (tgt <= cur) { res_el.innerHTML = '<span style="color:var(--muted)">Target is already met &mdash; no adjustment needed.</span>'; return; }
  var vol_l = get_pref().vol === 'L' ? vol : vol * 3.78541;
  var need = tgt - cur;
  var bs_tsp_total = Math.round(need * vol_l * 0.005 * 10) / 10;
  var max_per_day = 2;
  var sessions = need > max_per_day ? Math.ceil(need / max_per_day) : 1;
  var msg = '';
  if (need > 3) {
    msg += '<div style="background:#fff8e1;border-left:3px solid #f9a825;padding:8px 10px;border-radius:4px;margin-bottom:10px;font-size:12px">';
    msg += '<strong>Fish safety warning:</strong> A jump of ' + need + ' dKH is large. A rapid KH rise drives pH up with it &mdash; pH shock is acutely dangerous to fish and can be fatal within hours. Do not add the full amount at once.';
    msg += '</div>';
  }
  msg += 'Total needed: <strong>' + bs_tsp_total + ' tsp of baking soda (NaHCO₃)</strong> to go from ' + cur + ' &rarr; ' + tgt + ' dKH.';
  if (sessions > 1) {
    msg += '<br><br><strong>Spread over ' + sessions + ' days</strong> (max 2 dKH per day):';
    msg += '<div style="margin-top:6px;display:grid;grid-template-columns:auto 1fr;gap:3px 12px;font-size:12px">';
    var remaining_dkh = need;
    for (var j = 0; j < sessions; j++) {
      var day_dkh = Math.min(max_per_day, remaining_dkh);
      var day_tsp = Math.round(day_dkh * vol_l * 0.005 * 10) / 10;
      var from_dkh = Math.round((cur + j * max_per_day) * 10) / 10;
      var to_dkh   = Math.round((from_dkh + day_dkh) * 10) / 10;
      msg += '<span style="color:var(--muted)">Day ' + (j+1) + '</span>';
      msg += '<span>' + day_tsp + ' tsp &mdash; ' + from_dkh + ' &rarr; ' + to_dkh + ' dKH. Retest before next dose.</span>';
      remaining_dkh -= day_dkh;
    }
    msg += '</div>';
    if (need > 3) msg += '<div style="font-size:12px;margin-top:8px;color:var(--muted)">Each dose is best added during a partial water change &mdash; the fresh water buffers the pH shift and reduces stress on fish.</div>';
  }
  msg += '<div style="font-size:12px;color:var(--muted);margin-top:8px">Dissolve each dose in a cup of water before adding. For a more controlled rise use <strong>Seachem Alkaline Buffer</strong> per label, or add crushed coral to the filter as a passive long-term option.</div>';
  res_el.innerHTML = msg;
}
function sub_task(e) {
  e.preventDefault(); var f = e.target, tid = at();
  add_task(tid, f.type.value, f.name.value, f.freq ? f.freq.value : 7, f.last.value, f.notes.value, f.notify.value, f.notify_hour.value);
  r_maint();
}
function do_edit_task(id) {
  var d = ld(), t = d.tasks.find(function(x){ return x.id === id; });
  if (!t) return;
  if (t.fert_id || t.type === 'Fertilizer') {
    om('<div class="ctitle" style="margin-bottom:12px">Fertilizer Task</div>' +
      '<p style="margin:0 0 12px">This task was created from a fertilizer. To change its name or schedule, edit the fertilizer in <strong>My Tank &rarr; Fertilizers</strong>.</p>' +
      '<button class="btn bg" onclick="cm()">Close</button>');
    return;
  }
  var sel_type = function(v) {
    return ['Water Change','Filter Clean','Gravel Vac','Glass Wipe','Pruning','Water Test','Other'].map(function(opt) {
      return '<option' + (opt === v ? ' selected' : '') + '>' + opt + '</option>';
    }).join('');
  };
  var sel_notify = function(v) {
    return [['on_day','On due date'],['1_day_before','1 day before'],['2_days_before','2 days before'],['none','No reminder']].map(function(o) {
      return '<option value="' + o[0] + '"' + (o[0] === v ? ' selected' : '') + '>' + o[1] + '</option>';
    }).join('');
  };
  var sel_hour = function(v) { return mk_time_opts(v); };
  om('<div class="ctitle" style="margin-bottom:12px">Edit Task</div>' +
    '<form id="ef" data-tid="' + id + '" onsubmit="sub_edit_task(event,this.dataset.tid)">' +
    '<div class="frow">' +
    fg('Task Type', '<select name="type">' + sel_type(t.type) + '</select>') +
    fg('Task Name', '<input type="text" name="name" value="' + esc(t.name) + '" required>') +
    fg('Last Done', '<input type="date" name="last" value="' + (t.last_done || '') + '" required>') +
    '</div>' +
    fg('Repeat every', '<div style="display:flex;align-items:center;gap:6px"><input type="number" name="freq" value="' + (t.freq || 7) + '" min="1" style="width:80px"> days</div>') +
    fg('Notes', '<input type="text" name="notes" value="' + esc(t.notes || '') + '">') +
    '<div class="frow">' +
    fg('Remind me', '<select name="notify">' + sel_notify(t.notify || 'on_day') + '</select>') +
    fg('At time', '<select name="notify_hour">' + sel_hour(get_notify_min(t)) + '</select>') +
    '</div>' +
    '<div style="display:flex;gap:8px;margin-top:12px">' +
    '<button type="submit" class="btn bp" style="flex:1">Save</button>' +
    '<button type="button" class="btn bg" style="flex:1" onclick="cm()">Cancel</button>' +
    '</div></form>');
}
function sub_edit_task(e, id) {
  e.preventDefault();
  var f = e.target, d = ld(), t = d.tasks.find(function(x){ return x.id === id; });
  if (!t) return;
  t.type = f.type.value;
  t.name = f.name.value;
  t.last_done = f.last.value;
  t.dow = null; t.freq = parseInt(f.freq.value) || 7;
  t.next_due = next_due(f.last.value, f.freq.value);
  t.notes = f.notes.value;
  t.notify = f.notify.value;
  t.notify_min = parseInt(f.notify_hour.value);
  sv(d); cm(); r_maint();
}

function parse_sched_min(s) {
  if (!s || s.indexOf(':') === -1) return null;
  var p = s.split(':');
  return parseInt(p[0]) * 60 + parseInt(p[1]);
}
function sched_dur_h(a, b) {
  if (a === null || b === null) return null;
  var d = b - a; if (d <= 0) d += 1440;
  return Math.round(d / 6) / 10;
}
function sched_overlaps(a_on, a_off, b_on, b_off) {
  function in_rng(t, on, off) { return off > on ? t >= on && t < off : t >= on || t < off; }
  return in_rng(a_on, b_on, b_off) || in_rng(b_on, a_on, a_off);
}
function r_sched_check(tank, salt, co2_info) {
  if (!tank) return '';
  var l_on  = parse_sched_min(tank.sched_light_on);
  var l_off = parse_sched_min(tank.sched_light_off);
  var c_on  = parse_sched_min(tank.sched_co2_on);
  var c_off = parse_sched_min(tank.sched_co2_off);
  var a_on  = parse_sched_min(tank.sched_air_on);
  var a_off = parse_sched_min(tank.sched_air_off);
  var has_sched = l_on !== null || c_on !== null || a_on !== null;
  if (!has_sched) return '';
  var h = '<div style="display:flex;align-items:flex-start;gap:8px;margin-top:8px;font-size:13px">';
  h += '<span style="font-weight:600;min-width:50px;padding-top:1px">Schedule:</span>';
  h += '<div style="flex:1">';
  // Light
  if (l_on !== null && l_off !== null) {
    var l_dur = sched_dur_h(l_on, l_off);
    h += '<div style="margin-bottom:5px"><span style="color:var(--mid)">Light</span> <strong>' + tank.sched_light_on + ' &rarr; ' + tank.sched_light_off + '</strong> <span style="color:var(--muted)">(' + l_dur + ' h)</span> ' + pill_lbl('pok', 'Set') + '</div>';
  } else if (tank.sched_light_on || tank.sched_light_off) {
    h += '<div style="margin-bottom:5px"><span style="color:var(--mid)">Light</span> ' + pill_lbl('pwarn', 'Set both on + off') + '</div>';
  }
  // CO2 — freshwater only
  if (!salt) {
    if (c_on !== null && c_off !== null) {
      if (l_on !== null && l_off !== null) {
        var pre = l_on - c_on; if (pre < 0) pre += 1440;
        var post_raw = l_off - c_off;
        var co2_runs_past = post_raw < 0;
        var post = co2_runs_past ? -post_raw : post_raw;
        var c_issues = [];
        if (pre === 0) c_issues.push('CO2 turns on at the same time as lights. Start CO2 30-60 min before lights so it builds up before the photoperiod begins.');
        else if (pre < 30) c_issues.push('CO2 starts only ' + pre + ' min before lights. Aim for 30-60 min earlier so CO2 builds up before the photoperiod begins.');
        else if (pre > 90) c_issues.push('CO2 starts ' + pre + ' min before lights. 30-60 min is plenty — turning it on this early wastes CO2 overnight.');
        if (post === 0 || co2_runs_past) c_issues.push('CO2 runs until lights off or beyond. Stop CO2 30-60 min before lights go out so pH does not crash overnight.');
        else if (post < 30) c_issues.push('CO2 stops only ' + post + ' min before lights off. Aim for 30-60 min earlier to avoid a pH crash after lights out.');
        if (c_issues.length === 0) {
          h += '<div style="margin-bottom:5px"><span style="color:var(--mid)">CO2</span> <strong>' + tank.sched_co2_on + ' &rarr; ' + tank.sched_co2_off + '</strong> ' + pill_lbl('pok', 'Timing OK') + '<span style="font-size:11px;color:var(--muted);margin-left:4px">+' + pre + ' min before lights on, stops ' + post + ' min before lights off</span></div>';
        } else {
          h += '<div style="margin-bottom:5px"><span style="color:var(--mid)">CO2</span> <strong>' + tank.sched_co2_on + ' &rarr; ' + tank.sched_co2_off + '</strong> ' + pill_lbl('pwarn', 'Check timing') + c_issues.map(function(i){ return '<div style="font-size:11px;color:var(--warn);margin-top:3px">' + i + '</div>'; }).join('') + '</div>';
        }
      } else {
        h += '<div style="margin-bottom:5px"><span style="color:var(--mid)">CO2</span> <strong>' + tank.sched_co2_on + ' &rarr; ' + tank.sched_co2_off + '</strong> ' + pill_lbl('pok', 'Set') + '<span style="font-size:11px;color:var(--muted);margin-left:4px">Add light times too to check offset</span></div>';
      }
    } else if (tank.sched_co2_on || tank.sched_co2_off) {
      h += '<div style="margin-bottom:5px"><span style="color:var(--mid)">CO2</span> ' + pill_lbl('pwarn', 'Set both on + off') + '</div>';
    } else if (co2_info) {
      h += '<div style="margin-bottom:5px;font-size:12px;color:var(--muted)">CO2 schedule not set &mdash; add CO2 on/off times in tank settings to check timing against light.</div>';
    }
  }
  // Airstone
  if (a_on !== null && a_off !== null) {
    var a_conflict = !salt && co2_info && c_on !== null && c_off !== null && sched_overlaps(a_on, a_off, c_on, c_off);
    if (a_conflict) {
      h += '<div style="margin-bottom:5px"><span style="color:var(--mid)">Airstone</span> <strong>' + tank.sched_air_on + ' &rarr; ' + tank.sched_air_off + '</strong> ' + pill_lbl('pdanger', 'CO2 conflict') + '<div style="font-size:11px;color:var(--danger);margin-top:3px">Airstone overlaps with CO2 hours &mdash; this outgasses dissolved CO2 and reduces its effectiveness. Run the airstone at night when CO2 is off.</div></div>';
    } else {
      var a_note = (!salt && co2_info) ? '<span style="font-size:11px;color:var(--muted);margin-left:4px">No CO2 conflict</span>' : '';
      h += '<div style="margin-bottom:5px"><span style="color:var(--mid)">Airstone</span> <strong>' + tank.sched_air_on + ' &rarr; ' + tank.sched_air_off + '</strong> ' + pill_lbl('pok', 'OK') + a_note + '</div>';
    }
  } else if (tank.sched_air_on || tank.sched_air_off) {
    h += '<div style="margin-bottom:5px"><span style="color:var(--mid)">Airstone</span> ' + pill_lbl('pwarn', 'Set both on + off') + '</div>';
  }
  h += '</div></div>';
  return h;
}

async function r_recs() {
  var tid = at(), d = ld(), el = document.getElementById('p-recs');
  if (!d.tanks.find(function(t){return t.id===tid;})) { el.innerHTML = no_tank(); return; }
  check_reservoir_auto_dose();
  d = ld();
  var salt = is_salt(tid), reef = is_reef(tid);
  var tank = d.tanks.find(function(t){ return t.id === tid; });
  var pl_in_tank = d.plants.filter(function(x){ return x.tank_id === tid; });
  var sk = d.stock.filter(function(x){return x.tank_id===tid;});
  var light_hours = get_light_hours(tid);
  var co2_info = get_co2_info(tid);
  var filter_mult = get_filter_mult(tid);
  var _rcomp = await api_get('/api/calc/recs?tid=' + tid);
  var cur_bl = calc_bioload(tid);
  var pl_score = calc_plant_score(tid);
  var max_bl = Math.round(max_bioload(tank ? tank.gallons : 0, pl_score, calc_substrate_liters(tid)) * filter_mult);
  var bl_pct = max_bl > 0 ? Math.min(150, Math.round(cur_bl / max_bl * 100)) : 0;
  var bl_cls = bioload_cls(cur_bl, max_bl);
  var sub_total = calc_substrate_liters(tid);
  var sp_score = calc_space_score(tid);
  var sp_cap = max_space(tank ? tank.gallons : 0, sub_total, get_zone_mult(tid));
  var sp_pct = Math.min(150, Math.round(sp_score / sp_cap * 100));
  var sp_cls = bioload_cls(sp_score, sp_cap);
  var bl_bar_color = bl_cls === 'ok' ? 'var(--ok)' : bl_cls === 'warn' ? 'var(--warn)' : 'var(--danger)';
  var sp_bar_color = sp_cls === 'ok' ? 'var(--ok)' : sp_cls === 'warn' ? 'var(--warn)' : 'var(--danger)';
  var h = '';

  // Bioload card
  h += '<div class="card"><div class="ctitle">Stocking &amp; Bioload</div>';

  // Space score bar
  h += '<div style="margin-bottom:10px">';
  h += '<div style="display:flex;justify-content:space-between;align-items:baseline;margin-bottom:3px">';
  h += '<span style="font-size:13px;font-weight:600">Swimming Space</span>';
  h += '<span style="font-size:13px;font-weight:700;color:' + sp_bar_color + '">' + d_v(sp_score) + ' ' + v_lbl() + ' needed / ' + d_v(sp_cap) + ' ' + v_lbl() + ' available (' + sp_pct + '%)</span></div>';
  h += '<div class="bl-bar"><div class="bl-fill" style="width:' + Math.min(100,sp_pct) + '%;background:' + sp_bar_color + '"></div></div>';
  var sp_msg = sp_cls === 'danger' ? 'Tank is too small for swimming space. Fish are stressed. Move to a larger tank or reduce stocking.' : sp_cls === 'warn' ? 'Getting tight on swimming space. Avoid adding more fish.' : 'Swimming space within comfortable range.';
  h += '<p style="font-size:13px;color:' + sp_bar_color + ';margin-top:4px">' + sp_msg + '</p>';
  h += '</div>';

  // Waste load bar
  h += '<div style="margin-bottom:10px">';
  h += '<div style="display:flex;justify-content:space-between;align-items:baseline;margin-bottom:3px">';
  h += '<span style="font-size:13px;font-weight:600">Waste Load</span>';
  h += '<span style="font-size:13px;font-weight:700;color:' + bl_bar_color + '">' + cur_bl + ' / ' + max_bl + ' units (' + bl_pct + '%)</span></div>';
  h += '<div class="bl-bar"><div class="bl-fill" style="width:' + Math.min(100,bl_pct) + '%;background:' + bl_bar_color + '"></div></div>';
  var bl_msg, bl_mc;
  if (bl_cls === 'danger') {
    bl_mc = 'var(--danger)';
    var has_plants      = pl_in_tank.length >= 1;
    var plant_maxed     = pl_score >= 10;
    var filter_poor     = filter_mult < 1.0;
    var filter_maxed    = filter_mult > 1.0;
    var tgt_lo = Math.ceil((tank ? tank.gallons : 0) * 4);
    var tgt_hi = Math.ceil((tank ? tank.gallons : 0) * 6);
    var fixes = [];
    if (filter_poor) {
      fixes.push('upgrade filter to ' + d_fl(tgt_lo) + '-' + d_fl(tgt_hi) + ' ' + fl_lbl() + ' (low flow costs you 15% capacity)');
    } else if (!filter_maxed) {
      fixes.push('upgrade to a high-flow filter (6x+ turnover = ' + d_fl(tgt_hi) + '+ ' + fl_lbl() + ') for a 10% boost');
    }
    if (!plant_maxed) {
      fixes.push(has_plants ? 'add faster-absorbing plants (pothos, hornwort, duckweed) to reach a higher capacity tier' : 'add plants — pothos, hornwort or duckweed give the biggest capacity boost');
    }
    var already = [];
    if (filter_maxed)  already.push('filtration excellent');
    var pl_mult_pct = Math.round((pl_score >= 10 ? 0.4 : pl_score >= 6 ? 0.3 : pl_score >= 3 ? 0.2 : pl_score >= 1 ? 0.1 : 0) * 100);
    if (has_plants && pl_mult_pct > 0) already.push('plants +' + pl_mult_pct + '%');
    var already_txt = already.length ? ' (' + already.join(', ') + ' already applied)' : '';
    bl_msg = !fixes.length ? 'Overstocked' + already_txt + '. Setup fully optimised — only fix is to reduce fish count.' : 'Overstocked' + already_txt + '. Options: ' + fixes.join('; or ') + '.';
  } else if (bl_cls === 'warn') {
    bl_mc = 'var(--warn)';
    bl_msg = 'Nearing waste capacity. Hold off adding more fish and monitor water quality closely.';
  } else {
    bl_mc = 'var(--ok)';
    bl_msg = 'Waste load within safe range.';
  }
  h += '<p style="font-size:13px;color:' + bl_mc + ';margin-top:4px">' + bl_msg + '</p>';
  if (filter_mult !== 1.0) {
    var fmsg = filter_mult < 1.0 ? 'Filter flow below 4x turnover: capacity reduced by 15%.' : 'High-flow filter (6x+ turnover): +10% capacity bonus applied.';
    h += '<p style="font-size:12px;color:' + (filter_mult < 1.0 ? 'var(--danger)' : 'var(--ok)') + ';margin-top:4px">' + fmsg + '</p>';
  }
  if (pl_score > 0) {
    var pl_pct = Math.round((pl_score >= 10 ? 0.4 : pl_score >= 6 ? 0.3 : pl_score >= 3 ? 0.2 : 0.1) * 100);
    var pl_tier = pl_score >= 10 ? 'Heavily planted' : pl_score >= 6 ? 'Well planted' : pl_score >= 3 ? 'Planted' : 'Lightly planted';
    h += '<p style="font-size:12px;color:var(--muted);margin-top:4px">' + pl_tier + ': +' + pl_pct + '% waste capacity bonus (absorption score ' + (Math.round(pl_score * 10) / 10) + ').</p>';
  }
  h += '<p style="font-size:11px;color:var(--muted);margin-top:6px">Waste scale: 1=Very Low, 2=Low, 3=Medium, 4=High, 5=Very High &nbsp;|&nbsp; Space: size-adjusted ' + v_lbl() + ' needed vs available</p>';
  h += '</div></div>';

  // Equipment check card
  var filters_eq = d.equip.filter(function(x){ return x.tank_id === tid && x.type === 'Filter'; });
  var lights_eq = d.equip.filter(function(x){ return x.tank_id === tid && x.type === 'Light'; });
  var total_gph = 0;
  filters_eq.forEach(function(f){ if (f.config && f.config.flow_gph) total_gph += f.config.flow_gph; });
  var turnover = tank && tank.gallons && total_gph > 0 ? Math.round(total_gph / tank.gallons * 10) / 10 : 0;
  var needs_co2_plant = pl_in_tank.some(function(p){ return _pl[p.plant_id] && _pl[p.plant_id].co2; });
  var needs_high_light = pl_in_tank.some(function(p){ return _pl[p.plant_id] && _pl[p.plant_id].light === 'High'; });
  var needs_med_light  = !needs_high_light && pl_in_tank.some(function(p){ return _pl[p.plant_id] && _pl[p.plant_id].light === 'Medium'; });
  var heater_needed;
  var sp_all_recs = get_sp(d, tid);
  if (tank && tank.room_tmin != null) {
    heater_needed = sk.length === 0 ? tank.room_tmin < 72 : sk.some(function(s){ var sp = sp_all_recs[s.species_id]; return sp && tank.room_tmin < sp.tmin; });
  } else {
    heater_needed = sk.length === 0 || sk.some(function(s){ var sp = sp_all_recs[s.species_id]; return sp && sp.tmin >= 70; });
  }

  h += '<div class="card"><div class="ctitle">Equipment Check</div>';
  // Filter row
  h += '<div style="display:flex;align-items:center;gap:8px;margin-bottom:8px;font-size:13px">';
  h += '<span style="font-weight:600;min-width:50px">Filter:</span>';
  if (total_gph > 0 && tank) {
    var turn_cls = turnover < 4 ? 'pdanger' : turnover < 6 ? 'pwarn' : 'pok';
    var turn_lbl = turnover < 4 ? 'Low flow' : turnover < 6 ? 'OK' : 'Excellent';
    h += '<span>' + d_fl(total_gph) + ' ' + fl_lbl() + ' &mdash; ' + turnover + 'x turnover/hr</span> ' + pill_lbl(turn_cls, turn_lbl);
    if (turnover < 4 && tank) h += '<span style="font-size:12px;color:var(--danger);margin-left:8px">Needs ' + d_fl(Math.ceil(tank.gallons * 4)) + '+ ' + fl_lbl() + '</span>';
  } else if (filters_eq.length) {
    h += '<span style="color:var(--muted)">Filter added. Set ' + fl_lbl() + ' in equipment to see turnover rate.</span>';
  } else {
    h += '<span style="color:var(--muted)">No filter configured.</span>';
  }
  h += '</div>';
  // Light row
  h += '<div style="display:flex;align-items:flex-start;gap:8px;margin-bottom:8px;font-size:13px">';
  h += '<span style="font-weight:600;min-width:50px;padding-top:1px">Light:</span>';
  if (light_hours > 0) {
    var light_cls, light_lbl, light_note;
    var has_co2 = !!co2_info;
    if (needs_high_light) {
      if      (light_hours < 6)  { light_cls = 'pdanger'; light_lbl = 'Insufficient'; light_note = 'High-light plants need 8-10 h/day.'; }
      else if (light_hours < 8)  { light_cls = 'pwarn';   light_lbl = 'Too low';      light_note = 'Increase to 8-10 h for high-light plants.'; }
      else if (light_hours <= 10){ light_cls = 'pok';     light_lbl = 'Sufficient';   light_note = null; }
      else if (has_co2)          { light_cls = 'pwarn';   light_lbl = 'Overkill';     light_note = 'Above 10 h — CO2 helps but algae risk is elevated.'; }
      else                       { light_cls = 'pdanger'; light_lbl = 'Algae risk';   light_note = 'Above 10 h without CO2 will cause heavy algae growth.'; }
    } else if (needs_med_light) {
      if      (light_hours < 4)  { light_cls = 'pdanger'; light_lbl = 'Insufficient'; light_note = 'Medium-light plants need 6-8 h/day.'; }
      else if (light_hours < 6)  { light_cls = 'pwarn';   light_lbl = 'Too low';      light_note = 'Aim for 6-8 h for medium-light plants.'; }
      else if (light_hours <= 8) { light_cls = 'pok';     light_lbl = 'Sufficient';   light_note = null; }
      else if (light_hours <= 10){ light_cls = 'pwarn';   light_lbl = 'Overkill';     light_note = has_co2 ? 'Above 8 h — plants can use it with CO2, but watch for algae.' : 'Above 8 h without CO2 increases algae risk.'; }
      else                       { light_cls = 'pdanger'; light_lbl = 'Algae risk';   light_note = 'Reduce to 8 h max — excess light without CO2 causes algae.'; }
    } else {
      if      (light_hours <= 8) { light_cls = 'pok';     light_lbl = 'Good';         light_note = null; }
      else if (light_hours <= 10){ light_cls = 'pwarn';   light_lbl = 'Overkill';     light_note = 'Above 8 h for low-light plants — monitor for algae.'; }
      else                       { light_cls = 'pdanger'; light_lbl = 'Algae risk';   light_note = 'Reduce to 6-8 h — extended photoperiod promotes algae growth.'; }
    }
    h += '<div><span>' + light_hours + ' h/day</span> ' + pill_lbl(light_cls, light_lbl);
    if (light_note) h += '<div style="font-size:11px;color:var(--muted);margin-top:3px">' + light_note + '</div>';
    h += '</div>';
  } else if (lights_eq.length) {
    h += '<span style="color:var(--muted)">Light added. Set hours/day in equipment config.</span>';
  } else {
    h += '<span style="color:var(--muted)">No light configured.</span>';
  }
  h += '</div>';
  // CO2 row — freshwater only
  if (!salt) {
  h += '<div style="font-size:13px">';
  h += '<div style="display:flex;align-items:center;gap:8px">';
  h += '<span style="font-weight:600;min-width:50px">CO2:</span>';
  if (co2_info) {
    h += '<span>' + esc(co2_info.type) + (co2_info.hours ? ', ' + co2_info.hours + 'h/day' : '') + (co2_info.bps ? ', ' + co2_info.bps + ' BPS' : '') + '</span> ' + pill_lbl('pok', 'Active');
  } else if (needs_co2_plant) {
    h += '<span style="color:var(--danger)">No CO2 system added, but plants require it.</span>';
  } else {
    h += '<span style="color:var(--muted)">Not required for your current plants.</span> ' + pill_lbl('pok', 'Not needed');
  }
  h += '</div>';
  if (co2_info) {
    if (light_hours > 0 && co2_info.hours > 0 && co2_info.hours < light_hours) {
      h += '<div style="font-size:12px;color:var(--warn);margin-top:3px">Tip: run CO2 1h before lights on, stop 1h before lights off</div>';
    }
    var is_liquid = co2_info.type.indexOf('Liquid') !== -1;
    var is_diy    = co2_info.type.indexOf('DIY') !== -1;
    if (!is_liquid && tank && tank.liters > 0) {
      var l_per_bps = pl_score >= 10 ? 20 : pl_score >= 6 ? 25 : pl_score >= 3 ? 35 : 50;
      var rec_bps = Math.round(tank.liters / l_per_bps * 10) / 10;
      var bps_density = pl_score >= 10 ? 'heavily planted' : pl_score >= 6 ? 'well planted' : pl_score >= 3 ? 'moderately planted' : 'lightly planted';
      var bps_feedback = '';
      if (co2_info.bps > 0) {
        if      (co2_info.bps < rec_bps * 0.5) bps_feedback = ' &mdash; <span style="color:var(--warn)">your ' + co2_info.bps + ' BPS looks low</span>';
        else if (co2_info.bps > rec_bps * 2.0) bps_feedback = ' &mdash; <span style="color:var(--warn)">your ' + co2_info.bps + ' BPS may be too high</span>';
        else                                   bps_feedback = ' &mdash; <span style="color:var(--ok)">your ' + co2_info.bps + ' BPS is in range</span>';
      }
      h += '<div style="font-size:12px;color:var(--muted);margin-top:4px">Recommended starting point: <strong>' + rec_bps + ' BPS</strong> for ' + Math.round(tank.liters) + ' L, ' + bps_density + bps_feedback + '.</div>';
      h += '<div style="font-size:11px;color:var(--muted);margin-top:2px">' + (is_diy ? 'DIY yeast output varies with temperature &mdash; a CO2 drop checker is more reliable than counting bubbles.' : 'Fine-tune using a CO2 drop checker &mdash; target the green zone (20&ndash;30 ppm).') + '</div>';
    }
    if (is_liquid) {
      h += '<div style="font-size:12px;color:var(--muted);margin-top:3px">Liquid supplement &mdash; dose per label, not by BPS. Most effective in low-tech tanks with slow-growing plants.</div>';
    }
    var co2_eq = d.equip.find(function(x){ return x.tank_id === tid && x.type === 'CO2 System'; });
    var co2_cfg_eq = co2_eq ? (co2_eq.config || {}) : {};
    if (co2_cfg_eq.co2_size_g && co2_cfg_eq.co2_refill_date && co2_info && co2_info.bps > 0 && co2_info.hours > 0) {
      var ref_date = co2_cfg_eq.co2_last_cfg_date || co2_cfg_eq.co2_refill_date;
      var days_since_cfg = Math.max(0, Math.floor((new Date() - new Date(ref_date+'T00:00:00')) / 86400000));
      var daily_g = co2_info.bps * co2_info.hours * 0.5;
      var total_used_g = Math.min((co2_cfg_eq.co2_used_g || 0) + days_since_cfg * daily_g, co2_cfg_eq.co2_size_g);
      var remaining_g = Math.max(co2_cfg_eq.co2_size_g - total_used_g, 0);
      var pct = Math.round(remaining_g / co2_cfg_eq.co2_size_g * 100);
      var days_left = daily_g > 0 ? Math.round(remaining_g / daily_g) : null;
      var bar_color = pct > 40 ? 'var(--ok)' : pct > 20 ? 'var(--warn)' : 'var(--danger)';
      h += '<div style="margin-top:8px;padding:8px 10px;background:#f4f6fa;border-radius:6px">';
      h += '<div style="font-size:11px;font-weight:700;color:var(--mid);text-transform:uppercase;letter-spacing:0.5px;margin-bottom:6px">CO2 Cylinder</div>';
      h += '<div class="bl-bar"><div class="bl-fill" style="width:' + pct + '%;background:' + bar_color + '"></div></div>';
      h += '<div style="display:flex;justify-content:space-between;font-size:12px;margin-top:4px">';
      var co2_rem_lbl = remaining_g >= 1000 ? (Math.round(remaining_g / 100) / 10) + ' kg' : Math.round(remaining_g) + ' g';
      var co2_tot_lbl = co2_cfg_eq.co2_size_g >= 1000 ? (co2_cfg_eq.co2_size_g / 1000) + ' kg' : co2_cfg_eq.co2_size_g + ' g';
      h += '<span style="color:var(--muted)">~' + co2_rem_lbl + ' remaining of ' + co2_tot_lbl + ' (' + pct + '%)</span>';
      h += '<span style="color:' + bar_color + ';font-weight:600">' + (days_left !== null ? '~' + days_left + ' days left' : '') + '</span></div>';
      if (days_left !== null) {
        var empty_dt = new Date(new Date().getTime() + days_left * 86400000);
        h += '<div style="font-size:12px;color:var(--muted);margin-top:3px">Est. refill needed: <strong>' + empty_dt.toDateString().replace(/^\S+ /,'') + '</strong></div>';
      }
      if (pct <= 20) {
        h += '<div style="font-size:12px;color:var(--danger);font-weight:600;margin-top:4px">&#x26A0; Cylinder likely low &mdash; plan a refill soon. Update the refill date after filling.</div>';
      }
      if (co2_cfg_eq.co2_working_bar != null) {
        var bar_cls = co2_cfg_eq.co2_working_bar < 1 ? 'var(--danger)' : co2_cfg_eq.co2_working_bar < 2 ? 'var(--warn)' : 'var(--ok)';
        var wp_disp = co2_cfg_eq.co2_wp_val != null ? (co2_cfg_eq.co2_wp_val + ' ' + (co2_cfg_eq.co2_wp_unit || 'bar')) : (co2_cfg_eq.co2_working_bar + ' bar');
        h += '<div style="font-size:12px;margin-top:4px">Working pressure: <strong style="color:' + bar_cls + '">' + wp_disp + '</strong>' + (co2_cfg_eq.co2_working_bar < 1 ? ' &mdash; nearly empty, refill now' : co2_cfg_eq.co2_working_bar < 2 ? ' &mdash; getting low' : '') + '</div>';
      }
      h += '<div style="font-size:11px;color:var(--muted);margin-top:3px">Estimate based on ' + co2_info.bps + ' BPS &times; ' + co2_info.hours + ' h/day. Actual usage varies by setup.</div>';
      h += '</div>';
    } else if (co2_info && co2_info.bps > 0) {
      h += '<div style="font-size:12px;color:var(--muted);margin-top:6px">Add canister size and last refill date in Equipment to track CO2 remaining.</div>';
    }
  }
  h += '</div>';
  // Drop Checker row
  var dc_eq = d.equip.find(function(x){ return x.tank_id === tid && x.type === 'CO2 Drop Checker'; });
  if (co2_info || dc_eq) {
    h += '<div style="display:flex;align-items:flex-start;gap:8px;margin-top:8px;font-size:13px">';
    h += '<span style="font-weight:600;min-width:80px;padding-top:1px">Drop<br>Checker:</span>';
    if (!dc_eq) {
      h += '<span style="color:var(--muted)">Not added. Recommended for fine-tuning CO2 &mdash; add it in Equipment &amp; Life.</span>';
    } else {
      var dc_col = (dc_eq.config || {}).dc_color;
      var dc_sol = (dc_eq.config || {}).dc_solution;
      if (!dc_col) {
        h += '<span style="color:var(--muted)">Added but not checked yet. Edit the equipment entry to log the current color reading.</span>';
      } else {
        var dc_pill = dc_col === 'Green' ? pill_lbl('pok', 'CO2 Ideal') : dc_col === 'Yellow' ? pill_lbl('pdanger', 'CO2 Too High') : pill_lbl('pwarn', 'CO2 Too Low');
        var dc_note = dc_col === 'Green' ? 'CO2 is in the ideal range (20&ndash;30 ppm).'
          : dc_col === 'Yellow' ? 'CO2 is too high (&gt;30 ppm). Reduce injection rate. Watch fish for gasping at the surface.'
          : 'CO2 is too low. Increase injection rate or check diffuser placement.';
        if (dc_sol === 'Tap Water') dc_note += ' <span style="color:var(--warn);font-size:11px">(Tap water reference &mdash; switch to 4 dKH solution for accurate readings.)</span>';
        h += '<div>' + dc_pill + '<div style="font-size:12px;color:var(--muted);margin-top:3px">' + dc_note + '</div></div>';
      }
    }
    h += '</div>';
  }
  } // end !salt CO2 section
  // Saltwater equipment checks
  if (salt) {
    var skimmer_eq = d.equip.find(function(x){ return x.tank_id===tid && x.type==='Protein Skimmer'; });
    var ato_eq = d.equip.find(function(x){ return x.tank_id===tid && x.type==='ATO (Auto Top-Off)'; });
    var ph_eq = d.equip.find(function(x){ return x.tank_id===tid && (x.type==='Powerhead / Wave Maker'); });
    h += '<div style="display:flex;align-items:center;gap:8px;margin-top:8px;font-size:13px">';
    h += '<span style="font-weight:600;min-width:80px">Protein Skimmer:</span>';
    if (skimmer_eq) h += pill_lbl('pok', 'Added');
    else h += '<span style="color:var(--danger)">No protein skimmer &mdash; required for all saltwater tanks.</span> ' + pill_lbl('pdanger', 'Missing');
    h += '</div>';
    h += '<div style="display:flex;align-items:center;gap:8px;margin-top:6px;font-size:13px">';
    h += '<span style="font-weight:600;min-width:80px">ATO:</span>';
    if (ato_eq) h += pill_lbl('pok', 'Added');
    else h += '<span style="color:var(--warn)">No ATO &mdash; evaporation raises salinity. Consider adding one.</span> ' + pill_lbl('pwarn', 'Recommended');
    h += '</div>';
    if (reef) {
      h += '<div style="display:flex;align-items:center;gap:8px;margin-top:6px;font-size:13px">';
      h += '<span style="font-weight:600;min-width:80px">Powerhead:</span>';
      if (ph_eq) h += pill_lbl('pok', 'Added');
      else h += '<span style="color:var(--warn)">Reef tanks need 20&ndash;50&times; flow for coral health.</span> ' + pill_lbl('pwarn', 'Recommended');
      h += '</div>';
    }
  }
  // Heater row
  var heater_w = get_heater_watts(tid);
  var rec_w = tank ? Math.ceil(tank.gallons * 5) : 0;
  h += '<div style="display:flex;align-items:center;gap:8px;margin-top:8px;font-size:13px">';
  h += '<span style="font-weight:600;min-width:50px">Heater:</span>';
  var heaters_eq = d.equip.filter(function(x){ return x.tank_id === tid && x.type === 'Heater'; });
  if (heater_w > 0) {
    h += '<span>' + heater_w + 'W installed</span> ';
    if (heater_w >= rec_w) {
      h += pill_lbl('pok', 'Good');
    } else {
      h += pill_lbl('pdanger', 'Underpowered');
      h += '<span style="font-size:12px;color:var(--danger);margin-left:8px">Recommend ' + rec_w + 'W+ for a ' + d_v(tank ? tank.gallons : 0) + ' ' + v_lbl() + ' tank (5W/gal rule)</span>';
    }
  } else if (heaters_eq.length) {
    h += '<span style="color:var(--muted)">Heater added — set wattage in equipment config to check sizing.</span>';
  } else {
    if (heater_needed) {
      h += '<span style="color:var(--muted)">No heater configured. Tropical fish need stable warm water.</span>';
    } else {
      h += '<span style="color:var(--muted)">Not required for your fish and room temperature.</span> ' + pill_lbl('pok', 'Not needed');
    }
  }
  h += '</div>';
  h += r_sched_check(tank, salt, co2_info);
  h += '</div>';

  // Fertilizer / Additive Reservoirs card — dosing reservoirs with daily breakdown
  var tank_res_r = (d.reservoirs||[]).filter(function(r){return r.tank_id===tid && r.daily_dose_ml;});
  if (tank_res_r.length) {
    h += '<div class="card"><div class="ctitle">' + (salt ? 'Additive Dosing Reservoirs' : 'Fertilizer Reservoirs') + '</div>';
    tank_res_r.forEach(function(r) {
      var total = reservoir_total_ml(r);
      var rem = reservoir_remaining(r);
      var hh_r = r.timer_min != null ? Math.floor(r.timer_min/60) : null;
      var mm_r = r.timer_min != null ? r.timer_min%60 : null;
      var time_txt = hh_r !== null ? (hh_r>12?hh_r-12:(hh_r||12))+':'+(mm_r<10?'0'+mm_r:mm_r)+(hh_r<12?' AM':' PM') : '';
      var daily_parts = total > 0 ? (r.ingredients||[]).map(function(ing){
        var frt = d.ferts.find(function(x){return x.id===ing.fert_id;});
        var cpd = Math.round(ing.concentrate_ml/total*r.daily_dose_ml*100)/100;
        return (frt?esc(frt.name):'?')+' '+cpd+'ml';
      }) : [];
      var pct = rem ? rem.pct : 100;
      var days_left = rem ? rem.days_left : null;
      var bar_col = (pct <= 10 || (days_left != null && days_left <= 2)) ? 'var(--danger)'
                  : (pct <= 30 || (days_left != null && days_left <= 5)) ? 'var(--warn)'
                  : 'var(--ok)';
      h += '<div style="margin-bottom:12px">' +
        '<div style="display:flex;justify-content:space-between;align-items:baseline">' +
        '<strong style="font-size:14px">' + esc(r.name) + '</strong>' +
        (rem ? '<span style="font-size:12px;color:' + bar_col + ';font-weight:600">' + rem.remaining_ml + ' ml left' + (rem.doses_left!=null?' &middot; '+rem.doses_left+' doses':'') + (rem.days_left!=null&&rem.days_left!==rem.doses_left?' (~'+rem.days_left+'d)':'') + '</span>' : '') +
        '</div>' +
        (rem ? '<div style="background:#e8edf2;border-radius:4px;height:5px;margin:4px 0"><div style="background:' + bar_col + ';border-radius:4px;height:5px;width:' + Math.min(100,pct) + '%"></div></div>' : '') +
        '<div style="font-size:12px;color:var(--muted);margin-top:2px">' +
        fmt_dose_sched(r) + (time_txt ? ' at ' + time_txt : '') + (r.timer_sec ? ' (' + r.timer_sec + 's)' : '') +
        '</div>' +
        (daily_parts.length ? '<div style="font-size:12px;color:#555;margin-top:3px">Per dose: ' + daily_parts.join(' &middot; ') + ' concentrate</div>' : '') +
        '</div>';
    });
    h += '</div>';
  }
  if (!sk.length) {
    h += '<div class="card"><div class="empty-s"><h2>No Livestock Added</h2>' +
      '<p>Add fish' + (salt ? ', corals, or invertebrates' : ' or shrimp') + ' in the Equipment &amp; Life tab to see parameter recommendations.</p></div></div>';
    el.innerHTML = h; return;
  }

  var rng = overlap(tid), lr = last_r(tid);
  if (rng.all_ok) {
    h += '<div class="cok">&#x2713; All species in this tank are compatible</div>';
  } else {
    h += '<div class="cwarn">&#x26A0; Compatibility issue detected</div>';
    var pairs = bad_pairs(rng.sl, tid);
    if (pairs.length) {
      h += '<div class="card"><div class="ctitle" style="color:var(--danger)">Incompatible Pairs</div>' +
           '<ul style="padding-left:18px;font-size:13px;line-height:1.9">';
      pairs.forEach(function(p) {
        h += '<li><strong>' + esc(p.a) + '</strong> + <strong>' + esc(p.b) + '</strong>';
        if (p.ps.length) h += ' — parameter conflict: ' + p.ps.join(', ');
        if (p.beh) h += '<br><span style="color:var(--danger);font-size:12px">&#x1F6AB; ' + esc(p.beh) + '</span>';
        h += '</li>';
      });
      h += '</ul></div>';
    }
  }

  var plant_temp_note = (!salt && rng.pl_names && rng.pl_names.length) ? ' (includes plants: ' + rng.pl_names.join(', ') + ')' : '';
  h += '<div class="card"><div class="ctitle">Recommended Water Parameters</div>' +
    (plant_temp_note ? '<p style="font-size:12px;color:var(--muted);margin:0 0 8px">Temperature range accounts for fish and plants in this tank' + plant_temp_note + '.</p>' : '') +
    '<div class="tw"><table><tr><th>Parameter</th><th>Safe Range</th><th>Current Reading</th><th>Status</th><th>Notes</th></tr>';
  var rp;
  if (salt) {
    var no3_mn = 0, no3_mx = reef ? 5 : 20;
    var po4_mx = reef ? 0.03 : 0.5;
    rp = [
      {l:'Temperature', u:t_lbl(), mn:rng.temp.ok?d_t(rng.temp.min):null, mx:rng.temp.ok?d_t(rng.temp.max):null, k:'temp_f', tox:false, conv:d_t},
      {l:'Salinity',    u:'ppt',  mn:33, mx:36,   k:'salinity', tox:false, conv:null},
      {l:'Ammonia',     u:'ppm',  mn:0,  mx:0,    k:'ammonia',  tox:true,  conv:null},
      {l:'Nitrite',     u:'ppm',  mn:0,  mx:0,    k:'nitrite',  tox:true,  conv:null},
      {l:'Nitrate',     u:'ppm',  mn:no3_mn, mx:no3_mx, k:'nitrate', tox:false, conv:null, hint: reef ? 'Reef: keep below 5 ppm for coral health' : 'FOWLR: keep below 20 ppm'},
      {l:'pH',          u:'',     mn:8.1, mx:8.4,  k:'ph', tox:false, conv:null},
      {l:'Alkalinity (KH)', u:'dKH', mn:8, mx:11, k:'kh',       tox:false, conv:null},
      {l:'Calcium',     u:'ppm',  mn:380, mx:450,  k:'calcium',  tox:false, conv:null},
      {l:'Magnesium',   u:'ppm',  mn:1250,mx:1350, k:'magnesium',tox:false, conv:null},
      {l:'Phosphate',   u:'ppm',  mn:0,  mx:po4_mx, k:'phosphate', tox:false, conv:null, hint: reef ? 'Reef: keep below 0.03 ppm' : 'FOWLR: keep below 0.5 ppm'}
    ];
  } else {
    rp = [
      {l:'Temperature', u:t_lbl(), mn:rng.temp.ok?d_t(rng.temp.min):null, mx:rng.temp.ok?d_t(rng.temp.max):null, k:'temp_f', tox:false, conv:d_t},
      {l:'Ammonia',     u:'ppm', mn:0, mx:0, k:'ammonia', tox:true,  conv:null},
      {l:'Nitrite',     u:'ppm', mn:0, mx:0, k:'nitrite', tox:true,  conv:null},
      {l:'Nitrate',     u:'ppm', mn:0, mx:20, k:'nitrate', tox:false, conv:null},
      {l:'pH',          u:'',    mn:rng.ph.ok?rng.ph.min:null, mx:rng.ph.ok?rng.ph.max:null, k:'ph', tox:false, conv:null},
      {l:'Hardness (GH)',u:'dGH',mn:rng.gh.ok?rng.gh.min:null, mx:rng.gh.ok?rng.gh.max:null, k:'gh', tox:false, conv:null},
      {l:'Carbonate Hardness (KH)', u:'dKH', mn:3, mx:8, k:'kh', tox:false, conv:null}
    ];
    if (lr && lr.tds != null)       rp.push({l:'TDS',            u:'ppm', mn:100, mx:400, k:'tds',       tox:false, conv:null});
    if (lr && lr.phosphate != null) rp.push({l:'Phosphate (PO4)',u:'ppm', mn:0.5, mx:2,   k:'phosphate', tox:false, conv:null});
  }
  rp.forEach(function(p) {
    var raw = lr ? lr[p.k] : null, cur = (p.conv && raw !== null) ? p.conv(raw) : raw;
    var mn_chk = p.k === 'temp_f' ? (rng.temp.ok?rng.temp.min:null) : p.mn;
    var mx_chk = p.k === 'temp_f' ? (rng.temp.ok?rng.temp.max:null) : p.mx;
    var c = cls_val(raw, mn_chk, mx_chk, p.tox);
    var rt = p.tox ? '0 ppm' : (p.mn !== null && p.mx !== null ? p.mn + (p.u?' '+p.u:'') + ' – ' + p.mx + (p.u?' '+p.u:'') : '—');
    // Mute ammonia/nitrite during active nitrogen cycle
    var cyc_recs = cycle_status(tid);
    var cyc_active_recs = tank && !tank.cycled && cyc_recs && cyc_recs.phase >= 1 && cyc_recs.phase < 4;
    if (cyc_active_recs && (p.k === 'ammonia' || p.k === 'nitrite') && c !== 'muted') {
      c = 'ok';
      h += '<tr><td>' + p.l + (p.hint ? '<br><span style="font-size:10px;color:var(--muted)">' + p.hint + '</span>' : '') + '</td><td>' + rt + '</td><td>' + (cur !== null ? cur + (p.u?' '+p.u:'') : '—') + '</td>' +
           '<td><span class="pill pmuted" title="Normal during nitrogen cycle">Cycling</span></td>' +
           '<td style="font-size:12px;color:var(--muted)">Normal during nitrogen cycle — no action needed.</td></tr>';
      return;
    }
    // Build explanation for warn/danger
    var note = '';
    if (c !== 'ok' && c !== 'muted' && raw !== null) {
      var disp = cur !== null ? cur : raw;
      if (p.tox) {
        note = disp > 0.5 ? 'Toxic — do a 25–50% water change immediately.' : 'Trace detected — should be 0. Partial water change recommended.';
      } else if (mn_chk !== null && mx_chk !== null) {
        var hi = (p.conv ? p.conv(mx_chk) : mx_chk), lo = (p.conv ? p.conv(mn_chk) : mn_chk);
        if (disp > hi) note = 'Too high — safe range for your fish is ' + lo + '–' + hi + (p.u?' '+p.u:'') + '.';
        else if (disp < lo) note = 'Too low — safe range for your fish is ' + lo + '–' + hi + (p.u?' '+p.u:'') + '.';
        else note = 'Close to the limit — safe range is ' + lo + '–' + hi + (p.u?' '+p.u:'') + '.';
      } else if (p.k === 'nitrate') {
        note = raw > 40 ? 'Too high — do a 50% water change. Above 40 ppm stresses fish.' : 'Elevated — aim for below 20 ppm. Schedule a water change.';
      } else if (p.k === 'kh') {
        note = raw < 1 ? 'Critical — pH buffering nearly gone. A pH crash can happen overnight. Add crushed coral to the filter immediately.' :
               raw < 3 ? 'Low — pH stability at risk. Add crushed coral or use a carbonate buffer to raise it gradually.' :
               raw > 12 ? 'Very high — limits CO2 availability in planted tanks. Replace part of each water change with RO water to lower slowly.' :
                          'Slightly high — generally harmless for most fish.';
      } else if (p.k === 'tds') {
        note = raw < 100 ? 'Low — may indicate very soft/pure water. Fine for some shrimp but most fish need higher mineral content.' :
               raw > 400 ? 'High — consider more frequent water changes or mixing in RO water.' : '';
      } else if (p.k === 'phosphate') {
        note = salt ? (raw > po4_mx ? (reef ? 'Too high for reef — target below 0.03 ppm. Use GFO or water changes.' : 'High — may fuel algae. Increase water changes.') : '') :
               raw < 0.2 ? 'Very low — can trigger green spot algae on leaves and glass.' :
               raw > 2 ? 'High — may fuel algae growth. Increase water change frequency.' : '';
      } else if (p.k === 'salinity') {
        note = raw < 30 ? 'Critically low — fish are stressed. Top up with pre-mixed saltwater immediately.' :
               raw < 33 ? 'Low — target 33–36 ppt for most marine fish.' :
               raw > 38 ? 'Very high — dilute with RODI water (never fresh tap water).' :
               raw > 36 ? 'Slightly high — top off with RODI water only to lower salinity gradually.' : '';
      }
    } else if (c === 'muted') {
      note = 'No reading logged yet.';
    }
    // Append which specific livestock species are out of range
    if (!p.tox && c !== 'ok' && c !== 'muted' && raw !== null && rng && rng.sl) {
      var aff = find_affected(rng.sl, p.k, raw, tid);
      if (aff.length) {
        var aff_str = aff.map(function(a) {
          return a.name + ' (' + (a.dir === 'max' ? 'max' : 'min') + ' ' + a.val + (p.u ? ' ' + p.u : '') + ')';
        }).join(', ');
        note += (note ? ' ' : '') + 'Affected: ' + aff_str + '.';
      }
    }
    var note_style = c === 'danger' ? 'color:var(--danger)' : c === 'warn' ? 'color:var(--warn)' : 'color:var(--muted)';
    h += '<tr><td>' + p.l + (p.hint ? '<br><span style="font-size:10px;color:var(--muted)">' + p.hint + '</span>' : '') + '</td><td>' + rt + '</td><td>' + (cur !== null ? cur + (p.u?' '+p.u:'') : '—') + '</td><td>' + pill(c) + '</td>' +
         '<td style="font-size:12px;' + note_style + '">' + note + '</td></tr>';
  });
  h += '</table></div></div>';

  h += '<div class="card"><div class="ctitle">Per-Species Requirements</div>' +
    '<div class="tw"><table style="font-size:11px"><tr><th>Species</th><th>Level</th><th>Size</th><th>Min Tank</th><th>Temp (' + t_lbl() + ')</th><th>pH</th>' +
    (salt ? '<th>Salinity (ppt)</th><th>Reef Safe</th>' : '<th>GH</th>') +
    '<th>Bioload</th>' + (salt ? '<th>Breeding</th>' : '<th>M:F Ratio</th><th>Breeding</th>') + '<th>Notes</th></tr>';
  rng.sl.forEach(function(sp) {
    var bl_lbl = sp.bioload <= 1 ? 'VLow' : sp.bioload <= 2 ? 'Low' : sp.bioload <= 3 ? 'Med' : sp.bioload <= 4 ? 'High' : 'VHigh';
    var bl_inv_note = sp.inv ? '<br><span style="font-size:10px;color:var(--muted)">×0.3 inv.</span>' : '';
    var cuc_note = sp.cuc ? '<br><span style="font-size:10px;color:var(--ok)">CUC — no bioload</span>' : '';
    var lvl_color = sp.level === 'Advanced' ? 'var(--danger)' : sp.level === 'Intermediate' ? 'var(--warn)' : 'var(--ok)';
    var tank_warn = tank && sp.min_gal && tank.gallons < sp.min_gal;
    var reef_safe_cell = '';
    if (salt) {
      var rs = sp.reef_safe;
      if (rs === true)              reef_safe_cell = '<span style="color:var(--ok);font-weight:700">Yes</span>';
      else if (rs === false)        reef_safe_cell = '<span style="color:var(--danger);font-weight:700">No</span>';
      else if (rs === 'with_caution') reef_safe_cell = '<span style="color:var(--warn);font-weight:700">Caution</span>';
      else                          reef_safe_cell = '<span style="color:var(--muted)">—</span>';
    }
    // Gender Ratio and Breeding columns (freshwater only)
    var ratio_cell = '', breed_cell = '';
    if (!salt) {
    ratio_cell = sp.breeds === false ? '<span style="color:var(--muted);font-size:11px">Can&#39;t breed</span>' :
      (sp.breed_cond && sp.breed_cond.ratio) ? '<span style="font-weight:700">' + sp.breed_cond.ratio + '</span>' :
      sp.breeds ? '<span style="color:var(--muted)">Any</span>' : '<span style="color:var(--muted)">—</span>';
    // Breeding column — water-aware
    breed_cell = '<span style="color:var(--muted)">—</span>';
    if (sp.breeds === false) {
      breed_cell = '<span style="color:var(--muted);font-size:12px">No</span>';
      if (sp.breed_note) breed_cell += '<br><span style="font-size:11px;color:var(--muted)" title="' + esc(sp.breed_note) + '">' + esc(sp.breed_note.length > 45 ? sp.breed_note.slice(0,45)+'…' : sp.breed_note) + '</span>';
    } else if (sp.breeds) {
      var st_entry = sk.find(function(s){ return s.species_id === sp.sid; });
      var m_cnt = st_entry ? (st_entry.male || 0) : 0;
      var f_cnt = st_entry ? (st_entry.female || 0) : 0;
      var sex_warn = ((m_cnt > 0 || f_cnt > 0) && (m_cnt === 0 || f_cnt === 0))
        ? '<div style="color:var(--warn);font-size:11px;font-weight:700;margin-bottom:2px">&#x26A0; ' + (m_cnt === 0 ? 'All female' : 'All male') + ' — cannot breed</div>'
        : '';
      var ratio_warn = '';
      if (sp.breed_cond && sp.breed_cond.ratio && m_cnt > 0 && f_cnt > 0) {
        var rp2 = sp.breed_cond.ratio.match(/(\d+)M:(\d+)F/);
        if (rp2 && (m_cnt * parseInt(rp2[2]) !== f_cnt * parseInt(rp2[1]))) {
          ratio_warn = '<div style="color:var(--warn);font-size:11px">Ratio ' + m_cnt + 'M:' + f_cnt + 'F &mdash; rec. ' + sp.breed_cond.ratio + '</div>';
        }
      }
      var bc_color = sp.breeds === 'Easy' ? 'var(--ok)' : sp.breeds === 'Moderate' ? 'var(--warn)' : 'var(--muted)';
      breed_cell = sex_warn + ratio_warn + '<span style="color:' + bc_color + ';font-weight:700;font-size:12px">' + sp.breeds + '</span>';
      var bc = sp.breed_cond, unmet = [];
      if (bc && lr) {
        if (bc.tmin != null && lr.temp_f != null && d_t(lr.temp_f) < d_t(bc.tmin)) unmet.push('needs &ge;' + d_t(bc.tmin) + t_lbl());
        if (bc.tmax != null && lr.temp_f != null && d_t(lr.temp_f) > d_t(bc.tmax)) unmet.push('needs &le;' + d_t(bc.tmax) + t_lbl());
        if (bc.pmax != null && lr.ph != null && lr.ph > bc.pmax) unmet.push('needs pH &le;' + bc.pmax);
        if (bc.gmax != null && lr.gh != null && lr.gh > bc.gmax) unmet.push('needs GH &le;' + bc.gmax);
        breed_cell += unmet.length
          ? '<br><span style="color:var(--muted);font-size:11px">' + unmet.join(', ') + '</span>'
          : '<br><span style="color:var(--ok);font-size:11px">&#x1F95A; Conditions met</span>';
      } else if (!lr) {
        breed_cell += '<br><span style="color:var(--muted);font-size:11px">Log water to check</span>';
      }
      if (sp.breed_note) {
        var short_note = sp.breed_note.length > 45 ? sp.breed_note.slice(0, 45) + '…' : sp.breed_note;
        breed_cell += '<br><span style="font-size:11px;color:var(--muted)" title="' + esc(sp.breed_note) + '">' + esc(short_note) + '</span>';
      }
      if (sp.fry_fate) {
        var ff_color = sp.fry_fate === 'guarded' ? 'var(--ok)' : sp.fry_fate === 'hidden' ? 'var(--warn)' : 'var(--danger)';
        var ff_lbl = sp.fry_fate === 'guarded' ? '&#x1F6E1; Parents guard fry' : sp.fry_fate === 'hidden' ? '&#x1F33F; Fry hide in plants' : '&#x26A0; Fry eaten in community';
        breed_cell += '<br><span style="font-size:11px;color:' + ff_color + '">' + ff_lbl + '</span>';
      }
    }
    } // end !salt breeding block
    var salt_breed_cell = '';
    if (salt) {
      if (sp.breeds) {
        var sbc_color = sp.breeds === 'Easy' ? 'var(--ok)' : sp.breeds === 'Moderate' ? 'var(--warn)' : 'var(--muted)';
        salt_breed_cell = '<span style="color:' + sbc_color + ';font-weight:700;font-size:12px">' + sp.breeds + '</span>';
        if (sp.breed_note) {
          var sbn = sp.breed_note.length > 45 ? sp.breed_note.slice(0, 45) + '…' : sp.breed_note;
          salt_breed_cell += '<br><span style="font-size:11px;color:var(--muted)" title="' + esc(sp.breed_note) + '">' + esc(sbn) + '</span>';
        }
        if (sp.fry_fate) {
          var sff_color = sp.fry_fate === 'guarded' ? 'var(--ok)' : sp.fry_fate === 'hidden' ? 'var(--warn)' : 'var(--danger)';
          var sff_lbl = sp.fry_fate === 'guarded' ? '&#x1F6E1; Parents guard fry' : sp.fry_fate === 'hidden' ? '&#x1F33F; Fry hide' : '&#x26A0; Fry eaten';
          salt_breed_cell += '<br><span style="font-size:11px;color:' + sff_color + '">' + sff_lbl + '</span>';
        }
      } else {
        salt_breed_cell = '<span style="color:var(--muted);font-size:11px">Not available</span>';
      }
    }
    var sp_note_short = sp.note ? (sp.note.length > 38 ? sp.note.slice(0, 38) + '…' : sp.note) : '';
    h += '<tr><td><strong>' + esc(sp.name) + '</strong></td>' +
         '<td style="color:' + lvl_color + ';font-weight:700">' + (sp.level || 'Beginner') + '</td>' +
         '<td style="white-space:nowrap">' + (sp.size_in ? sp.size_in + '"' : '-') + '</td>' +
         '<td style="white-space:nowrap' + (tank_warn ? ';color:var(--danger);font-weight:700' : '') + '">' + (sp.min_gal ? d_v(sp.min_gal) + ' ' + v_lbl() : '-') + (tank_warn ? ' &#x26A0;' : '') + '</td>' +
         '<td style="white-space:nowrap">' + d_t(sp.tmin) + '-' + d_t(sp.tmax) + '</td>' +
         '<td style="white-space:nowrap">' + sp.pmin + '-' + sp.pmax + '</td>' +
         (salt ? '<td style="white-space:nowrap">' + sp.gmin + '–' + sp.gmax + '</td><td>' + reef_safe_cell + '</td>'
               : '<td style="white-space:nowrap">' + sp.gmin + '-' + sp.gmax + '</td>') +
         '<td style="white-space:nowrap">' + bl_lbl + bl_inv_note + cuc_note + '</td>' +
         (salt ? '<td>' + salt_breed_cell + '</td>' : '<td style="white-space:nowrap">' + ratio_cell + '</td><td>' + breed_cell + '</td>') +
         '<td style="color:var(--muted)" title="' + esc(sp.note) + '">' + esc(sp_note_short) + '</td></tr>';
  });
  h += '</table></div></div>';

  if (!salt && pl_in_tank.length) {
    var fish_tmin = rng.temp.ok ? rng.temp.min : null;
    var fish_tmax = rng.temp.ok ? rng.temp.max : null;
    h += '<div class="card"><div class="ctitle">Plant Requirements</div>';
    if (needs_co2_plant && !co2_info) {
      h += '<div style="background:#fef3d5;border-radius:6px;padding:8px 12px;color:#8a5a00;font-size:13px;font-weight:600;margin-bottom:10px">&#x26A0; One or more plants require CO2 injection. Add CO2 System equipment.</div>';
    }
    h += '<div class="tw"><table><tr><th>Plant</th><th>Temp (' + t_lbl() + ')</th><th>Light Needed</th><th>CO2</th><th>Difficulty</th><th>Care Note</th></tr>';
    pl_in_tank.forEach(function(p) {
      var pd = _pl[p.plant_id];
      if (pd) {
        var temp_ok = true;
        if (fish_tmin !== null && fish_tmax !== null) {
          temp_ok = pd.tmax >= fish_tmin && pd.tmin <= fish_tmax;
        }
        var light_warn = (pd.light === 'High' && light_hours > 0 && light_hours < 8) ? ' &#x26A0;' : '';
        h += '<tr><td><strong>' + esc(p.name) + '</strong></td>' +
             '<td' + (temp_ok ? '' : ' style="color:var(--danger);font-weight:700"') + '>' + d_t(pd.tmin) + '-' + d_t(pd.tmax) + (temp_ok ? '' : ' &#x26A0;') + '</td>' +
             '<td>' + pd.light + light_warn + '</td>' +
             '<td>' + (pd.co2 ? '<strong style="color:var(--warn)">Yes</strong>' : 'No') + '</td>' +
             '<td>' + pd.diff + '</td>' +
             '<td style="font-size:12px;color:var(--muted)">' + esc(pd.note) + '</td></tr>';
      } else {
        h += '<tr><td><strong>' + esc(p.name) + '</strong></td><td colspan="5" style="color:var(--muted)">Custom plant - no database info</td></tr>';
      }
    });
    h += '</table></div></div>';
  }

  // Food Guide card
  var food_needs = _rcomp ? _rcomp.food_recs : null;
  if (food_needs && Object.keys(food_needs).length) {
    var daily = [], supplement = [], treat = [];
    Object.keys(food_needs).forEach(function(fid) {
      var info = _food[fid]; if (!info) return;
      var for_names = food_needs[fid].join(', ');
      var row = '<tr><td style="font-weight:600;font-size:13px">' + esc(info.name) + '</td>' +
                '<td style="font-size:12px;color:var(--muted)">' + esc(info.desc) + '</td>' +
                '<td style="font-size:12px;color:var(--mid);white-space:nowrap">' + esc(for_names) + '</td></tr>';
      if (info.cat === 'daily')       daily.push(row);
      else if (info.cat === 'supplement') supplement.push(row);
      else                            treat.push(row);
    });
    function food_section(title, color, rows) {
      if (!rows.length) return '';
      return '<div style="margin-bottom:12px">' +
        '<div style="font-size:11px;font-weight:700;color:' + color + ';text-transform:uppercase;letter-spacing:0.5px;margin-bottom:6px">' + title + '</div>' +
        '<div class="tw"><table><tr><th>Food</th><th>Notes</th><th>Species</th></tr>' + rows.join('') + '</table></div></div>';
    }
    h += '<div class="card"><div class="ctitle">Food Guide</div>' +
         '<p style="font-size:12px;color:var(--muted);margin:0 0 10px">Recommended foods based on your current livestock. Where possible, a single food covers multiple species.</p>' +
         food_section('Daily feeding', 'var(--ok)', daily) +
         food_section('Supplements', 'var(--mid)', supplement) +
         food_section('Treats (2-3x per week)', 'var(--warn)', treat) +
         '</div>';
  }

  el.innerHTML = h;
}

// ===== MODALS =====
function om(h) { document.getElementById('mb').innerHTML = h; document.getElementById('ov').classList.add('on'); }
function cm() { document.getElementById('ov').classList.remove('on'); }

// ===== TANK MODALS =====
function upd_tank_type_ui(sel) {
  var row = document.getElementById('salt_subtype_row');
  if (row) row.style.display = sel.value === 'salt' ? '' : 'none';
  var cs = document.getElementById('co2_sched_row');
  if (cs) cs.style.display = sel.value === 'salt' ? 'none' : '';
}
function do_add_tank() {
  var td = today_str();
  om('<div class="mtitle">Add Tank</div>' +
    '<form onsubmit="sub_add_tank(event)">' +
    fg('Tank Name', '<input type="text" name="name" placeholder="e.g. Living Room 20G" required>') +
    fg('Tank Type', '<select name="tank_type" onchange="upd_tank_type_ui(this)" style="width:100%"><option value="fresh">Freshwater</option><option value="salt">Saltwater</option></select>') +
    '<div id="salt_subtype_row" style="display:none">' +
    fg('Saltwater Type', '<select name="salt_subtype" style="width:100%"><option value="fowlr">FOWLR (Fish-Only With Live Rock)</option><option value="reef">Reef Tank</option></select>') +
    '</div>' +
    '<div class="frow">' + vol_flds('', '') + '</div>' +
    fg('Setup Date', '<input type="date" name="setup" value="' + td + '" required>') +
    '<div style="font-size:12px;color:var(--muted);font-weight:600;margin-bottom:2px">Room Temperature — without any heater (' + t_lbl() + ')</div>' +
    '<div style="font-size:11px;color:var(--muted);margin-bottom:6px">Used to suggest fish that suit your climate and determine if a heater is needed.</div>' +
    '<div class="frow">' +
    fg('Min ' + t_lbl(), '<input type="number" name="room_tmin" placeholder="e.g. ' + (get_pref().temp === 'C' ? '20' : '68') + '">') +
    fg('Max ' + t_lbl(), '<input type="number" name="room_tmax" placeholder="e.g. ' + (get_pref().temp === 'C' ? '28' : '82') + '">') +
    '</div>' +
    '<div style="font-size:12px;color:var(--muted);font-weight:600;margin-bottom:2px">Tank Dimensions (optional — cm)</div>' +
    '<div style="font-size:11px;color:var(--muted);margin-bottom:6px">Used for zone-based swimming space calculations (surface/mid/bottom).</div>' +
    '<div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px">' +
    fg('Length (cm)', '<input type="number" name="length_cm" placeholder="e.g. 90" min="0">') +
    fg('Width (cm)', '<input type="number" name="width_cm" placeholder="e.g. 45" min="0">') +
    fg('Height (cm)', '<input type="number" name="height_cm" placeholder="e.g. 45" min="0">') +
    '</div>' +
    fg('Notes', '<textarea name="notes" placeholder="Optional notes about your tank"></textarea>') +
    '<div class="fg"><label style="display:flex;align-items:center;gap:6px;cursor:pointer;font-weight:400">' +
    '<input type="checkbox" name="is_qt">' +
    'Use as Quarantine Tank &#x1F52C;</label>' +
    '<div style="font-size:11px;color:var(--muted);margin-top:3px">Track fish quarantine periods and get notified when they&rsquo;re ready to move.</div></div>' +
    '<div class="mact"><button type="button" class="btn bg" onclick="cm()">Cancel</button><button type="submit" class="btn bp">Add Tank</button></div>' +
    '</form>');
}
function sub_add_tank(e) {
  e.preventDefault(); var f = e.target;
  var lit = parseFloat(f.lit.value) || 0;
  var gal = parseFloat(f.gal.value) || 0;
  if (get_pref().vol === 'L' && lit) gal = lit / 3.78541;
  add_tank(f.name.value, gal, f.setup.value, f.notes.value, inp_t(f.room_tmin.value), inp_t(f.room_tmax.value), f.length_cm.value, f.width_cm.value, f.height_cm.value, f.tank_type.value, f.salt_subtype ? f.salt_subtype.value : 'fowlr', f.is_qt ? f.is_qt.checked : false);
  cm(); init();
}

// ===== PREVIEW TANK =====
function upd_prev_bar() {
  var bar = document.getElementById('prev_bar');
  var tabs = document.querySelector('.tabs');
  if (!bar) return;
  var d = ld(), tid = at();
  var t = d.tanks.find(function(x){ return x.id === tid; });
  var show = !!(t && t.preview);
  bar.style.display = show ? '' : 'none';
  if (tabs) tabs.style.marginTop = show ? '38px' : '';
}

function copy_tank_data(src_id, dst_id) {
  var d = ld();
  ['equip','plants','stock','ferts','water'].forEach(function(k) {
    d[k].filter(function(x){ return x.tank_id === src_id; }).forEach(function(x) {
      var copy = JSON.parse(JSON.stringify(x));
      copy.id = gid(); copy.tank_id = dst_id;
      d[k].push(copy);
    });
  });
  sv(d);
}

function do_add_preview() {
  var d = ld();
  var real_tanks = d.tanks.filter(function(t){ return !t.preview; });
  var opts = '<option value="">-- Start fresh --</option>' +
    real_tanks.map(function(t){ return '<option value="' + t.id + '">' + esc(t.name) + '</option>'; }).join('');
  var td = today_str();
  om('<div class="mtitle">&#x1F9EA; Create Preview Tank</div>' +
    '<p style="font-size:13px;color:var(--muted);margin-bottom:14px">A preview tank lets you test fish and plant combinations without affecting your real data. It is excluded from exports.</p>' +
    '<form onsubmit="sub_add_preview(event)">' +
    fg('Copy setup from', '<select name="copy_from" onchange="prev_fill_name(this)">' + opts + '</select>') +
    fg('Preview name', '<input type="text" name="name" placeholder="e.g. Preview: Living Room 20G" required>') +
    '<div class="frow">' + vol_flds('', '') + '</div>' +
    fg('Setup Date', '<input type="date" name="setup" value="' + td + '" required>') +
    '<div class="mact"><button type="button" class="btn bg" onclick="cm()">Cancel</button><button type="submit" class="btn bp">Create Preview</button></div>' +
    '</form>');
}

function prev_fill_name(sel) {
  var d = ld();
  var t = d.tanks.find(function(x){ return x.id === sel.value; });
  var f = sel.form;
  if (t) {
    f.name.value = 'Preview: ' + t.name;
    f.gal.value  = Math.round(t.gallons * 10) / 10;
    f.lit.value  = Math.round(t.gallons * 3.78541 * 10) / 10;
    f.setup.value = t.setup_date;
  } else {
    f.name.value = '';
    f.gal.value  = '';
    f.lit.value  = '';
  }
}

function sub_add_preview(e) {
  e.preventDefault(); var f = e.target;
  var copy_from = f.copy_from ? f.copy_from.value : '';
  var g = parseFloat(f.gal.value) || 0;
  var l = parseFloat(f.lit.value) || 0;
  if (!g && l) g = l / 3.78541;
  if (!g) {
    var src = copy_from ? ld().tanks.find(function(t){ return t.id === copy_from; }) : null;
    if (src) g = src.gallons;
  }
  if (!g) { alert('Enter tank volume'); return; }
  g = Math.round(g * 100) / 100;
  var src_tank = copy_from ? ld().tanks.find(function(t){ return t.id === copy_from; }) : null;
  var t = {
    id: gid(),
    name: f.name.value.trim(),
    gallons: g,
    liters: g2l(g),
    setup_date: f.setup.value,
    notes: '',
    room_tmin: src_tank ? src_tank.room_tmin : null,
    room_tmax: src_tank ? src_tank.room_tmax : null,
    preview: true
  };
  var d = ld();
  d.tanks.push(t); sv(d); sat(t.id);
  if (copy_from) copy_tank_data(copy_from, t.id);
  cm(); init();
}

function do_del_preview() {
  var t = ld().tanks.find(function(x){ return x.id === at(); });
  if (!t || !t.preview) return;
  if (!confirm('Delete preview tank "' + t.name + '" and all its data?')) return;
  del_tank(t.id);
  init();
}
function do_edit_tank() {
  var t = ld().tanks.find(function(x){ return x.id === at(); }); if (!t) return;
  var tt = t.tank_type || 'fresh', st = t.salt_subtype || 'fowlr';
  om('<div class="mtitle">Edit Tank</div>' +
    '<form onsubmit="sub_edit_tank(event)">' +
    fg('Tank Name', '<input type="text" name="name" value="' + esc(t.name) + '" required>') +
    fg('Tank Type', '<select name="tank_type" onchange="upd_tank_type_ui(this)" style="width:100%"><option value="fresh"' + (tt==='fresh'?' selected':'') + '>Freshwater</option><option value="salt"' + (tt==='salt'?' selected':'') + '>Saltwater</option></select>') +
    '<div id="salt_subtype_row" style="display:' + (tt==='salt'?'':'none') + '">' +
    fg('Saltwater Type', '<select name="salt_subtype" style="width:100%"><option value="fowlr"' + (st==='fowlr'?' selected':'') + '>FOWLR (Fish-Only With Live Rock)</option><option value="reef"' + (st==='reef'?' selected':'') + '>Reef Tank</option></select>') +
    '</div>' +
    '<div class="frow">' + vol_flds(t.gallons, t.liters) + '</div>' +
    fg('Setup Date', '<input type="date" name="setup" value="' + t.setup_date + '" required>') +
    '<div style="font-size:12px;color:var(--muted);font-weight:600;margin-bottom:2px">Room Temperature — without any heater (' + t_lbl() + ')</div>' +
    '<div class="frow">' +
    fg('Min ' + t_lbl(), '<input type="number" name="room_tmin" value="' + (t.room_tmin != null ? d_t(t.room_tmin) : '') + '" placeholder="e.g. ' + (get_pref().temp === 'C' ? '20' : '68') + '">') +
    fg('Max ' + t_lbl(), '<input type="number" name="room_tmax" value="' + (t.room_tmax != null ? d_t(t.room_tmax) : '') + '" placeholder="e.g. ' + (get_pref().temp === 'C' ? '28' : '82') + '">') +
    '</div>' +
    '<div style="font-size:12px;color:var(--muted);font-weight:600;margin-bottom:2px">Tank Dimensions (optional — cm)</div>' +
    '<div style="font-size:11px;color:var(--muted);margin-bottom:6px">Used for zone-based swimming space calculations (surface/mid/bottom).</div>' +
    '<div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px">' +
    fg('Length (cm)', '<input type="number" name="length_cm" value="' + (t.length_cm || '') + '" placeholder="e.g. 90" min="0">') +
    fg('Width (cm)', '<input type="number" name="width_cm" value="' + (t.width_cm || '') + '" placeholder="e.g. 45" min="0">') +
    fg('Height (cm)', '<input type="number" name="height_cm" value="' + (t.height_cm || '') + '" placeholder="e.g. 45" min="0">') +
    '</div>' +
    fg('Notes', '<textarea name="notes">' + esc(t.notes) + '</textarea>') +
    '<div class="fg"><label style="display:flex;align-items:center;gap:6px;cursor:pointer;font-weight:400">' +
    '<input type="checkbox" name="show_feed_log"' + (t.show_feed_log ? ' checked' : '') + '>' +
    'Show Feeding Log in the Logs tab</label></div>' +
    '<div class="fg"><label style="display:flex;align-items:center;gap:6px;cursor:pointer;font-weight:400">' +
    '<input type="checkbox" name="is_qt"' + (t.is_qt ? ' checked' : '') + '>' +
    'Use as Quarantine Tank &#x1F52C;</label>' +
    '<div style="font-size:11px;color:var(--muted);margin-top:3px">Track fish quarantine periods and get notified when they&rsquo;re ready to move.</div></div>' +
    '<div style="font-size:12px;color:var(--muted);font-weight:600;margin-bottom:2px;margin-top:12px">Daily Timer Schedule <span style="font-weight:400;font-size:11px">(optional)</span></div>' +
    '<div style="font-size:11px;color:var(--muted);margin-bottom:6px">When equipment turns on and off. Recommendations will check CO2 and airstone timing.</div>' +
    '<div class="frow">' +
    fg('Light On', '<input type="time" name="sched_light_on" value="' + (t.sched_light_on || '') + '">') +
    fg('Light Off', '<input type="time" name="sched_light_off" value="' + (t.sched_light_off || '') + '">') +
    '</div>' +
    '<div id="co2_sched_row" style="display:' + (tt==='salt'?'none':'') + '">' +
    '<div class="frow">' +
    fg('CO2 On', '<input type="time" name="sched_co2_on" value="' + (t.sched_co2_on || '') + '">') +
    fg('CO2 Off', '<input type="time" name="sched_co2_off" value="' + (t.sched_co2_off || '') + '">') +
    '</div></div>' +
    '<div class="frow">' +
    fg('Airstone On', '<input type="time" name="sched_air_on" value="' + (t.sched_air_on || '') + '">') +
    fg('Airstone Off', '<input type="time" name="sched_air_off" value="' + (t.sched_air_off || '') + '">') +
    '</div>' +
    '<div class="mact"><button type="button" class="btn bg" onclick="cm()">Cancel</button><button type="submit" class="btn bp">Save</button></div>' +
    '</form>');
}
function sub_edit_tank(e) {
  e.preventDefault(); var f = e.target;
  var lit = parseFloat(f.lit.value) || 0;
  var gal = parseFloat(f.gal.value) || 0;
  if (get_pref().vol === 'L' && lit) gal = lit / 3.78541;
  var sched = {
    light_on:  f.sched_light_on  ? (f.sched_light_on.value  || null) : null,
    light_off: f.sched_light_off ? (f.sched_light_off.value || null) : null,
    co2_on:    f.sched_co2_on    ? (f.sched_co2_on.value    || null) : null,
    co2_off:   f.sched_co2_off   ? (f.sched_co2_off.value   || null) : null,
    air_on:    f.sched_air_on    ? (f.sched_air_on.value    || null) : null,
    air_off:   f.sched_air_off   ? (f.sched_air_off.value   || null) : null
  };
  upd_tank(at(), f.name.value, gal, f.setup.value, f.notes.value, inp_t(f.room_tmin.value), inp_t(f.room_tmax.value), f.show_feed_log.checked, f.length_cm.value, f.width_cm.value, f.height_cm.value, f.tank_type.value, f.salt_subtype ? f.salt_subtype.value : 'fowlr', sched, f.is_qt ? f.is_qt.checked : false);
  cm(); init();
}
function do_edit_schedule() {
  var t = ld().tanks.find(function(x){return x.id===at();}); if (!t) return;
  var salt = is_salt(at());
  om('<div class="mtitle">Daily Timer Schedule</div>' +
    '<p style="font-size:12px;color:var(--muted);margin-bottom:12px">When equipment turns on and off. The Recommendations tab checks CO2 and airstone timing against light.</p>' +
    '<form onsubmit="sub_edit_schedule(event)">' +
    '<div style="font-size:12px;font-weight:600;color:var(--mid);margin-bottom:4px">Light</div>' +
    '<div class="frow">' +
    fg('On', '<input type="time" name="sched_light_on" value="' + (t.sched_light_on || '') + '">') +
    fg('Off', '<input type="time" name="sched_light_off" value="' + (t.sched_light_off || '') + '">') +
    '</div>' +
    (!salt ? ('<div style="font-size:12px;font-weight:600;color:var(--mid);margin-bottom:4px;margin-top:8px">CO2</div>' +
    '<div class="frow">' +
    fg('On', '<input type="time" name="sched_co2_on" value="' + (t.sched_co2_on || '') + '">') +
    fg('Off', '<input type="time" name="sched_co2_off" value="' + (t.sched_co2_off || '') + '">') +
    '</div>') : '') +
    '<div style="font-size:12px;font-weight:600;color:var(--mid);margin-bottom:4px;margin-top:8px">Airstone</div>' +
    '<div class="frow">' +
    fg('On', '<input type="time" name="sched_air_on" value="' + (t.sched_air_on || '') + '">') +
    fg('Off', '<input type="time" name="sched_air_off" value="' + (t.sched_air_off || '') + '">') +
    '</div>' +
    '<div class="mact"><button type="button" class="btn bg" onclick="cm()">Cancel</button><button type="submit" class="btn bp">Save</button></div>' +
    '</form>');
}
function sub_edit_schedule(e) {
  e.preventDefault(); var f = e.target;
  var sched = {
    light_on:  f.sched_light_on  ? (f.sched_light_on.value  || null) : null,
    light_off: f.sched_light_off ? (f.sched_light_off.value || null) : null,
    co2_on:    f.sched_co2_on    ? (f.sched_co2_on.value    || null) : null,
    co2_off:   f.sched_co2_off   ? (f.sched_co2_off.value   || null) : null,
    air_on:    f.sched_air_on    ? (f.sched_air_on.value    || null) : null,
    air_off:   f.sched_air_off   ? (f.sched_air_off.value   || null) : null
  };
  upd_tank_sched(at(), sched);
  cm(); r_life();
}
function do_del_tank() {
  var t = ld().tanks.find(function(x){ return x.id === at(); }); if (!t) return;
  om('<div class="mtitle">Delete Tank</div>' +
    '<p style="font-size:14px;margin-bottom:14px">Delete <strong>' + esc(t.name) + '</strong>? This removes all equipment, plants, livestock, tasks and water readings. Cannot be undone.</p>' +
    '<div class="mact"><button class="btn bg" onclick="cm()">Cancel</button><button class="btn bd" onclick="del_tank(at());cm();init()">Delete</button></div>');
}

// ===== EQUIPMENT MODALS =====
function upd_equip_form(sel) {
  var t = sel.value;
  var ids = ['eq_light_cfg','eq_filter_cfg','eq_co2_cfg','eq_heater_cfg','eq_substrate_cfg','eq_dc_cfg','eq_skimmer_cfg','eq_ato_cfg','eq_powerhead_cfg','eq_dosing_cfg','eq_uv_cfg','eq_svc_cfg'];
  ids.forEach(function(id) {
    var el = document.getElementById(id);
    if (el) el.style.display = 'none';
  });
  var show = {
    'Light': 'eq_light_cfg', 'Filter': 'eq_filter_cfg', 'CO2 System': 'eq_co2_cfg',
    'Heater': 'eq_heater_cfg', 'Substrate': 'eq_substrate_cfg', 'CO2 Drop Checker': 'eq_dc_cfg',
    'Protein Skimmer': 'eq_skimmer_cfg', 'ATO (Auto Top-Off)': 'eq_ato_cfg',
    'Powerhead / Wave Maker': 'eq_powerhead_cfg', 'Dosing Pump': 'eq_dosing_cfg',
    'UV Sterilizer': 'eq_uv_cfg'
  };
  if (show[t]) { var el2 = document.getElementById(show[t]); if (el2) el2.style.display = 'block'; }
  var svc_types = ['Filter','Heater','Light','CO2 System','Protein Skimmer','UV Sterilizer'];
  var sv_div = document.getElementById('eq_svc_cfg');
  if (sv_div) sv_div.style.display = svc_types.indexOf(t) !== -1 ? 'block' : 'none';
}

function build_equip_cfg_html(type, cfg) {
  var light_d = type === 'Light' ? 'block' : 'none';
  var filt_d = type === 'Filter' ? 'block' : 'none';
  var co2_d = type === 'CO2 System' ? 'block' : 'none';
  var dc_d = type === 'CO2 Drop Checker' ? 'block' : 'none';
  var c = cfg || {};
  var spec_opts = ['WRGB','White','RGB','Plant/Full Spectrum','Basic Fluorescent']
    .map(function(o){ return '<option' + (c.spectrum === o ? ' selected' : '') + '>' + o + '</option>'; }).join('');
  var fst_opts = ['Canister','HOB (Hang-on-Back)','Sponge','Internal','Sump']
    .map(function(o){ return '<option' + (c.style === o ? ' selected' : '') + '>' + esc(o) + '</option>'; }).join('');
  var co2_opts = ['Pressurized / Paintball','DIY Yeast','Liquid Supplement']
    .map(function(o){ return '<option' + (c.co2_type === o ? ' selected' : '') + '>' + o + '</option>'; }).join('');
  return '<div id="eq_light_cfg" style="display:' + light_d + '">' +
    '<div class="cfg-sep"></div><div style="font-size:12px;font-weight:600;color:var(--mid);margin-bottom:6px">Light Settings</div>' +
    '<div class="frow">' +
    fg('Wattage (W)', '<input type="number" name="light_watts" value="' + (c.watts||'') + '" placeholder="e.g. 34" min="0">') +
    fg('Spectrum', '<select name="light_spectrum">' + spec_opts + '</select>') +
    fg('Hours / Day', '<input type="number" name="light_hours" value="' + (c.hours||'') + '" placeholder="e.g. 7" min="0" max="24">') +
    '</div></div>' +
    '<div id="eq_filter_cfg" style="display:' + filt_d + '">' +
    '<div class="cfg-sep"></div><div style="font-size:12px;font-weight:600;color:var(--mid);margin-bottom:6px">Filter Settings</div>' +
    '<div class="frow">' +
    fg('Flow Rate (' + fl_lbl() + ')', '<input type="number" name="filter_gph" value="' + (c.flow_gph ? d_fl(c.flow_gph) : '') + '" placeholder="e.g. ' + d_fl(180) + '" min="0">') +
    fg('Filter Style', '<select name="filter_style">' + fst_opts + '</select>') +
    '</div></div>' +
    '<div id="eq_co2_cfg" style="display:' + co2_d + '">' +
    '<div class="cfg-sep"></div><div style="font-size:12px;font-weight:600;color:var(--mid);margin-bottom:6px">CO2 Settings</div>' +
    '<div class="frow">' +
    fg('CO2 Type', '<select name="co2_type" onchange="toggle_co2_fields(this)">' + co2_opts + '</select>') +
    '<div id="eq_co2_hours_row" style="display:' + (c.co2_type === 'Liquid Supplement' ? 'none' : '') + '">' +
    fg('Hours / Day', '<input type="number" name="co2_hours" value="' + (c.hours||'') + '" placeholder="e.g. 5" min="0" max="24">') +
    '</div>' +
    '</div>' +
    '<div id="eq_bps_row" style="display:' + ((c.co2_type === 'Liquid Supplement' || c.co2_type === 'DIY Yeast') ? 'none' : '') + '">' +
    '<div class="frow">' +
    fg('Bubble Rate (BPS)', '<input type="number" name="co2_bps" value="' + (c.bps||'') + '" placeholder="e.g. 2" min="0" step="0.5">') +
    '</div></div>' +
    '<div class="cfg-sep"></div><div style="font-size:12px;font-weight:600;color:var(--mid);margin-bottom:6px">Cylinder Tracking (optional)</div>' +
    '<div class="frow">' +
    fg('Cylinder Size', '<select name="co2_size_g"><option value="">— not set —</option>' +
       [['500','0.5 kg'],['1000','1 kg'],['2000','2 kg'],['3000','3 kg'],['5000','5 kg']].map(function(v){ return '<option value="' + v[0] + '"' + (String(c.co2_size_g)===v[0]?' selected':'') + '>' + v[1] + '</option>'; }).join('') +
       '</select>') +
    fg('Last Refill Date', '<input type="date" name="co2_refill_date" value="' + (c.co2_refill_date||'') + '">') +
    '</div>' +
    '<div class="frow">' +
    fg('Working Pressure <span style="font-weight:400;color:var(--muted)">optional</span>', '<div style="display:flex;gap:6px;align-items:center"><input type="number" name="co2_wp_val" value="' + (c.co2_wp_val||'') + '" placeholder="e.g. 50" min="0" step="0.5" style="flex:1"><select name="co2_wp_unit" style="width:70px">' + ['PSI','bar','MPa'].map(function(u){ return '<option value="' + u + '"' + (c.co2_wp_unit===u?' selected':'') + '>' + u + '</option>'; }).join('') + '</select></div><div style="font-size:11px;color:var(--muted);margin-top:3px">Read from secondary gauge. Nearly empty: &lt;15 PSI / &lt;1 bar / &lt;0.1 MPa.</div>') +
    '</div>' +
    '</div></div>' +
    '<div id="eq_heater_cfg" style="display:' + (type==='Heater'?'block':'none') + '">' +
    '<div class="cfg-sep"></div><div style="font-size:12px;font-weight:600;color:var(--mid);margin-bottom:6px">Heater Settings</div>' +
    '<div class="frow">' +
    fg('Wattage (W)', '<input type="number" name="heater_watts" value="' + (c.watts||'') + '" placeholder="e.g. 100 (5W per gallon)" min="0">') +
    fg('Heater Type', '<select name="heater_type"><option' + (c.heater_type==='Submersible'?' selected':'') + '>Submersible</option><option' + (c.heater_type==='Inline'?' selected':'') + '>Inline</option><option' + (c.heater_type==='Clip-on'?' selected':'') + '>Clip-on</option></select>') +
    '</div></div>' +
    '<div id="eq_substrate_cfg" style="display:' + (type==='Substrate'?'block':'none') + '">' +
    '<div class="cfg-sep"></div><div style="font-size:12px;font-weight:600;color:var(--mid);margin-bottom:6px">Substrate Settings</div>' +
    '<div class="frow">' +
    fg('Volume (L)', '<input type="number" name="substrate_vol" value="' + (c.substrate_liters||'') + '" placeholder="e.g. 11" min="0" step="0.5">', 'Volume of substrate in litres — used to calculate effective water volume for bioload') +
    '</div></div>' +
    '<div id="eq_dc_cfg" style="display:' + dc_d + '">' +
    '<div class="cfg-sep"></div><div style="font-size:12px;font-weight:600;color:var(--mid);margin-bottom:6px">Drop Checker Settings</div>' +
    '<div class="frow">' +
    fg('Solution', '<select name="dc_solution"><option' + (c.dc_solution==='4 dKH Reference'?' selected':'') + '>4 dKH Reference</option><option' + (c.dc_solution==='Tap Water'?' selected':'') + '>Tap Water</option></select>', 'Use 4 dKH reference water for accurate readings') +
    fg('Current Reading', '<select name="dc_color"><option value="">Not checked</option><option value="Blue"' + (c.dc_color==='Blue'?' selected':'') + '>Blue — CO2 too low</option><option value="Green"' + (c.dc_color==='Green'?' selected':'') + '>Green — CO2 ideal</option><option value="Yellow"' + (c.dc_color==='Yellow'?' selected':'') + '>Yellow — CO2 too high</option></select>') +
    '</div></div>' +
  '<div id="eq_svc_cfg" style="display:' + (['Filter','Heater','Light','CO2 System','Protein Skimmer','UV Sterilizer'].indexOf(type) !== -1 ? 'block' : 'none') + '">' +
  '<div class="cfg-sep"></div><div style="font-size:12px;font-weight:600;color:var(--mid);margin-bottom:6px">Service Reminder</div>' +
  '<div class="frow">' +
  fg('Service every (days)', '<input type="number" name="svc_interval" min="1" placeholder="e.g. 14" value="' + (c.svc_interval || '') + '">', 'How often this equipment needs cleaning or servicing') +
  fg('Last serviced', '<input type="date" name="svc_last" value="' + (c.svc_last || '') + '">') +
  '</div></div>' +
  '<div id="eq_skimmer_cfg" style="display:' + (type==='Protein Skimmer'?'block':'none') + '">' +
  '<div class="cfg-sep"></div><div style="font-size:12px;font-weight:600;color:var(--mid);margin-bottom:6px">Protein Skimmer Settings</div>' +
  '<div class="frow">' +
  fg('Rated Volume (gal)', '<input type="number" name="skimmer_vol" value="' + (c.skimmer_vol||'') + '" placeholder="e.g. 100" min="0">') +
  fg('Style', '<select name="skimmer_style"><option' + (c.skimmer_style==='Hang-On'?' selected':'') + '>Hang-On</option><option' + (c.skimmer_style==='In-Sump'?' selected':'') + '>In-Sump</option><option' + (c.skimmer_style==='Needle Wheel'?' selected':'') + '>Needle Wheel</option><option' + (c.skimmer_style==='Venturi'?' selected':'') + '>Venturi</option></select>') +
  '</div></div>' +
  '<div id="eq_ato_cfg" style="display:' + (type==='ATO (Auto Top-Off)'?'block':'none') + '">' +
  '<div class="cfg-sep"></div><div style="font-size:12px;font-weight:600;color:var(--mid);margin-bottom:6px">ATO Settings</div>' +
  '<div class="frow">' +
  fg('Reservoir Capacity (L)', '<input type="number" name="ato_res_l" value="' + (c.ato_res_l||'') + '" placeholder="e.g. 10" min="0" step="0.5">') +
  fg('Top-off Rate (ml/day)', '<input type="number" name="ato_rate_ml" value="' + (c.ato_rate_ml||'') + '" placeholder="e.g. 200" min="0">') +
  '</div></div>' +
  '<div id="eq_powerhead_cfg" style="display:' + (type==='Powerhead / Wave Maker'?'block':'none') + '">' +
  '<div class="cfg-sep"></div><div style="font-size:12px;font-weight:600;color:var(--mid);margin-bottom:6px">Powerhead Settings</div>' +
  '<div class="frow">' +
  fg('Flow Rate (' + fl_lbl() + ')', '<input type="number" name="powerhead_gph" value="' + (c.powerhead_gph ? d_fl(c.powerhead_gph) : '') + '" placeholder="e.g. ' + d_fl(500) + '" min="0">') +
  fg('Mode', '<select name="powerhead_mode"><option' + (c.powerhead_mode==='Constant'?' selected':'') + '>Constant</option><option' + (c.powerhead_mode==='Wave'?' selected':'') + '>Wave</option><option' + (c.powerhead_mode==='Pulse'?' selected':'') + '>Pulse</option></select>') +
  '</div></div>' +
  '<div id="eq_dosing_cfg" style="display:' + (type==='Dosing Pump'?'block':'none') + '">' +
  '<div class="cfg-sep"></div><div style="font-size:12px;font-weight:600;color:var(--mid);margin-bottom:6px">Dosing Pump Settings</div>' +
  '<div class="frow">' +
  fg('Channels', '<input type="number" name="dosing_channels" value="' + (c.dosing_channels||'') + '" placeholder="e.g. 2" min="1" max="8">') +
  fg('Dose per channel (ml/day)', '<input type="number" name="dosing_ml_day" value="' + (c.dosing_ml_day||'') + '" placeholder="e.g. 10" min="0" step="0.5">') +
  '</div></div>' +
  '<div id="eq_uv_cfg" style="display:' + (type==='UV Sterilizer'?'block':'none') + '">' +
  '<div class="cfg-sep"></div><div style="font-size:12px;font-weight:600;color:var(--mid);margin-bottom:6px">UV Sterilizer Settings</div>' +
  '<div class="frow">' +
  fg('Wattage (W)', '<input type="number" name="uv_watts" value="' + (c.uv_watts||'') + '" placeholder="e.g. 18" min="0">') +
  fg('Flow Rate (' + fl_lbl() + ')', '<input type="number" name="uv_gph" value="' + (c.uv_gph ? d_fl(c.uv_gph) : '') + '" placeholder="e.g. ' + d_fl(100) + '" min="0">') +
  '</div></div>';
}

function toggle_co2_fields(sel) {
  var bps_row   = document.getElementById('eq_bps_row');
  var hours_row = document.getElementById('eq_co2_hours_row');
  var v = sel.value;
  if (bps_row)   bps_row.style.display   = (v === 'Liquid Supplement' || v === 'DIY Yeast') ? 'none' : '';
  if (hours_row) hours_row.style.display  = v === 'Liquid Supplement' ? 'none' : '';
}

function read_equip_cfg(f) {
  var t = f.type.value, cfg = {};
  if (t === 'Light') {
    cfg.watts = parseFloat(f.light_watts.value) || 0;
    cfg.spectrum = f.light_spectrum.value;
    cfg.hours = parseFloat(f.light_hours.value) || 0;
  } else if (t === 'Filter') {
    cfg.flow_gph = inp_fl(f.filter_gph.value);
    cfg.style = f.filter_style.value;
  } else if (t === 'CO2 System') {
    cfg.co2_type = f.co2_type.value;
    cfg.hours = parseFloat(f.co2_hours.value) || 0;
    cfg.bps = parseFloat(f.co2_bps.value) || 0;
    cfg.co2_size_g = f.co2_size_g.value ? parseInt(f.co2_size_g.value) : null;
    cfg.co2_refill_date = f.co2_refill_date.value || null;
    cfg.co2_wp_val = f.co2_wp_val.value ? parseFloat(f.co2_wp_val.value) : null;
    cfg.co2_wp_unit = f.co2_wp_unit.value || 'bar';
    cfg.co2_working_bar = cfg.co2_wp_val != null ? (cfg.co2_wp_unit === 'PSI' ? cfg.co2_wp_val / 14.504 : cfg.co2_wp_unit === 'MPa' ? cfg.co2_wp_val * 10 : cfg.co2_wp_val) : null;
  } else if (t === 'Heater') {
    cfg.watts = parseFloat(f.heater_watts.value) || 0;
    cfg.heater_type = f.heater_type.value;
  } else if (t === 'Substrate') {
    cfg.substrate_liters = parseFloat(f.substrate_vol.value) || 0;
  } else if (t === 'CO2 Drop Checker') {
    cfg.dc_solution = f.dc_solution.value;
    cfg.dc_color = f.dc_color.value;
  } else if (t === 'Protein Skimmer') {
    cfg.skimmer_vol = parseFloat(f.skimmer_vol.value) || 0;
    cfg.skimmer_style = f.skimmer_style.value;
  } else if (t === 'ATO (Auto Top-Off)') {
    cfg.ato_res_l = parseFloat(f.ato_res_l.value) || 0;
    cfg.ato_rate_ml = parseFloat(f.ato_rate_ml.value) || 0;
  } else if (t === 'Powerhead / Wave Maker') {
    cfg.powerhead_gph = inp_fl(f.powerhead_gph.value);
    cfg.powerhead_mode = f.powerhead_mode.value;
  } else if (t === 'Dosing Pump') {
    cfg.dosing_channels = parseInt(f.dosing_channels.value) || 1;
    cfg.dosing_ml_day = parseFloat(f.dosing_ml_day.value) || 0;
  } else if (t === 'UV Sterilizer') {
    cfg.uv_watts = parseFloat(f.uv_watts.value) || 0;
    cfg.uv_gph = inp_fl(f.uv_gph.value);
  }
  var svc_i = f.svc_interval ? (parseInt(f.svc_interval.value) || 0) : 0;
  var svc_l = f.svc_last ? f.svc_last.value : '';
  if (svc_i > 0) cfg.svc_interval = svc_i;
  if (svc_l) cfg.svc_last = svc_l;
  return cfg;
}

function calc_substrate_liters(tid) {
  var d = ld();
  return d.equip.filter(function(e){ return e.tank_id === tid && e.type === 'Substrate'; })
    .reduce(function(sum, e){ return sum + ((e.config && e.config.substrate_liters) || 0); }, 0);
}
function calc_plant_score(tid) {
  var d = ld();
  var plants = d.plants.filter(function(p){ return p.tank_id === tid; });
  if (!plants.length) return 0;
  var score = 0;
  plants.forEach(function(p) {
    var sp = _pl[p.plant_id];
    var abs = sp ? (sp.nitrate_abs || 'medium') : 'medium';
    score += abs === 'very_high' ? 3 : abs === 'high' ? 2 : abs === 'low' ? 0.5 : 1;
  });
  return score;
}

function do_add_equip() {
  var type_list = get_equip_types(at());
  var type_opts = type_list.map(function(t){ return '<option>' + t + '</option>'; }).join('');
  om('<div class="mtitle">Add Equipment</div>' +
    '<form onsubmit="sub_add_equip(event)">' +
    '<div class="frow">' +
    fg('Type', '<select name="type" onchange="upd_equip_form(this)">' + type_opts + '</select>') +
    fg('Name / Model', '<input type="text" name="name" placeholder="e.g. Fluval 307" required>') +
    '</div><div class="frow">' +
    fg('Brand', '<input type="text" name="brand" placeholder="e.g. Fluval">') +
    fg('Notes', '<input type="text" name="notes" placeholder="Optional">') +
    '</div>' +
    fgh('Cost (' + (get_pref().currency || '₹') + ') <span style="font-weight:400;color:var(--muted)">(optional)</span>', '<input type="number" name="cost" min="0" step="0.01" placeholder="0.00">') +
    build_equip_cfg_html(type_list[0], {}) +
    '<div class="mact"><button type="button" class="btn bg" onclick="cm()">Cancel</button><button type="submit" class="btn bp">Add</button></div>' +
    '</form>');
}
function sub_add_equip(e) {
  e.preventDefault(); var f = e.target;
  var cfg = read_equip_cfg(f);
  if (f.type.value === 'CO2 System') {
    cfg.co2_used_g = 0;
    cfg.co2_last_cfg_date = cfg.co2_refill_date || today_str();
  }
  add_equip(at(), f.type.value, f.name.value, f.brand.value, f.notes.value, cfg, f.cost ? f.cost.value : '');
  cm(); r_life();
}

function sub_edit_equip(e) {
  e.preventDefault(); var f = e.target;
  var new_cfg = read_equip_cfg(f);
  if (f.type.value === 'CO2 System') {
    var d = ld();
    var old_eq = d.equip.find(function(x){ return x.id === f.dataset.id; });
    var old_cfg = old_eq ? (old_eq.config || {}) : {};
    var today = today_str();
    if (new_cfg.co2_refill_date !== old_cfg.co2_refill_date) {
      // refill — reset accumulator from new refill date
      new_cfg.co2_used_g = 0;
      new_cfg.co2_last_cfg_date = new_cfg.co2_refill_date || today;
    } else {
      // BPS/hours may have changed — lock in usage at old rate up to now
      var ref = old_cfg.co2_last_cfg_date || old_cfg.co2_refill_date;
      if (ref && old_cfg.bps > 0 && old_cfg.hours > 0) {
        var elapsed = Math.max(0, Math.floor((new Date(today+'T00:00:00') - new Date(ref+'T00:00:00')) / 86400000));
        var added = elapsed * old_cfg.bps * old_cfg.hours * 0.5;
        new_cfg.co2_used_g = Math.min((old_cfg.co2_used_g || 0) + added, old_cfg.co2_size_g || Infinity);
      } else {
        new_cfg.co2_used_g = old_cfg.co2_used_g || 0;
      }
      new_cfg.co2_last_cfg_date = today;
    }
  }
  upd_equip(f.dataset.id, f.type.value, f.name.value, f.brand.value, f.notes.value, new_cfg, f.cost ? f.cost.value : '');
  cm(); r_life();
}
function do_edit_equip(eid) {
  var eq = ld().equip.find(function(x){ return x.id === eid; }); if (!eq) return;
  var type_opts = get_equip_types(eq.tank_id || at())
    .map(function(o){ return '<option' + (eq.type === o ? ' selected' : '') + '>' + esc(o) + '</option>'; }).join('');
  om('<div class="mtitle">Edit Equipment</div>' +
    '<form data-id="' + eid + '" onsubmit="sub_edit_equip(event)">' +
    '<div class="frow">' +
    fg('Type', '<select name="type" onchange="upd_equip_form(this)">' + type_opts + '</select>') +
    fg('Name / Model', '<input type="text" name="name" value="' + esc(eq.name) + '" required>') +
    '</div><div class="frow">' +
    fg('Brand', '<input type="text" name="brand" value="' + esc(eq.brand) + '">') +
    fg('Notes', '<input type="text" name="notes" value="' + esc(eq.notes) + '">') +
    '</div>' +
    fgh('Cost (' + (get_pref().currency || '₹') + ') <span style="font-weight:400;color:var(--muted)">(optional)</span>', '<input type="number" name="cost" min="0" step="0.01" value="' + (eq.cost || '') + '" placeholder="0.00">') +
    build_equip_cfg_html(eq.type, eq.config) +
    '<div class="mact"><button type="button" class="btn bg" onclick="cm()">Cancel</button><button type="submit" class="btn bp">Save</button></div>' +
    '</form>');
}

// ===== PLANT MODAL =====

function upd_plant_form(sel) {
  var pid = sel.value;
  var cname_row = document.getElementById('pl_cname_row');
  var info_row = document.getElementById('pl_info_row');
  var req_el = document.getElementById('pl_req');
  var cname_inp = document.getElementById('pl_cname');
  if (pid === '_custom') {
    if (cname_row) cname_row.style.display = 'block';
    if (cname_inp) cname_inp.required = true;
    if (info_row) info_row.style.display = 'none';
  } else {
    if (cname_row) cname_row.style.display = 'none';
    if (cname_inp) cname_inp.required = false;
    var p = _pl[pid];
    if (p && req_el) {
      var co2_str = p.co2 ? 'Required' : 'Not needed';
      var pos_str = get_plant_pos(pid);
      var pos_color = pos_str === 'Foreground' ? 'var(--ok)' : pos_str === 'Midground' ? 'var(--mid)' : pos_str === 'Background' ? 'var(--deep)' : pos_str === 'Floating' ? '#4db8d4' : 'var(--muted)';
      req_el.innerHTML = '<span style="background:' + pos_color + ';color:#fff;font-size:11px;font-weight:700;padding:1px 7px;border-radius:10px;margin-right:6px">' + pos_str + '</span>' +
        'Temp: ' + d_t(p.tmin) + '-' + d_t(p.tmax) + t_lbl() + ' &nbsp;|&nbsp; Light: <strong>' + p.light + '</strong> &nbsp;|&nbsp; CO2: <strong>' + co2_str + '</strong> &nbsp;|&nbsp; ' + p.diff + '<br><span style="color:var(--muted)">' + esc(p.note) + '</span>';
      if (info_row) info_row.style.display = 'block';
    }
  }
}
function build_plant_opts(co2_f, light_f, search, pos_f) {
  var groups = ['Anubias','Bucephalandra','Cryptocoryne','Swords & Rosettes','Aponogeton','Lily & Bulb','Java Fern','Mosses','Floating','Stem Plants','Foreground & Carpet','Riparian / Emersed'];
  var q = search ? search.toLowerCase() : '';
  var h = '';
  groups.forEach(function(g) {
    var items = Object.keys(_pl).filter(function(k) {
      var p = _pl[k];
      if (p.group !== g) return false;
      if (co2_f === 'Yes' && !p.co2) return false;
      if (co2_f === 'No'  &&  p.co2) return false;
      if (light_f !== 'All' && p.light !== light_f) return false;
      if (pos_f && pos_f !== 'All' && get_plant_pos(k) !== pos_f) return false;
      if (q && p.name.toLowerCase().indexOf(q) === -1) return false;
      return true;
    });
    if (!items.length) return;
    h += '<optgroup label="' + g + '">';
    items.forEach(function(k) {
      var p = _pl[k];
      h += '<option value="' + k + '">' + p.name + ' (' + p.light + ' light' + (p.co2 ? ', CO2' : '') + ')</option>';
    });
    h += '</optgroup>';
  });
  h += '<option value="_custom">-- Other / Custom Plant --</option>';
  return h;
}
function filter_pl_list() {
  var q = (document.getElementById('pl_list_q') || {}).value || '';
  var pos = (document.getElementById('pl_list_pos') || {}).value || '';
  var rows = document.querySelectorAll('#pl_list_tbl tr[data-pname]');
  rows.forEach(function(row) {
    var nm = row.getAttribute('data-pname') || '';
    var rp = row.getAttribute('data-ppos') || '';
    row.style.display = ((!q || nm.indexOf(q.toLowerCase()) !== -1) && (!pos || rp === pos)) ? '' : 'none';
  });
}
function filter_plants() {
  var sel = document.querySelector('#mb select[name=pid]');
  var co2_sel = document.getElementById('pl_co2_filter');
  var light_sel = document.getElementById('pl_light_filter');
  var pos_sel = document.getElementById('pl_pos_filter');
  var search_el = document.getElementById('pl_search');
  if (!sel) return;
  var co2_f   = co2_sel   ? co2_sel.value   : 'All';
  var light_f = light_sel ? light_sel.value : 'All';
  var pos_f   = pos_sel   ? pos_sel.value   : 'All';
  var q       = search_el ? search_el.value : '';
  sel.innerHTML = build_plant_opts(co2_f, light_f, q, pos_f);
  upd_plant_form(sel);
}
function do_add_plant() {
  var td = today_str();
  var popts = build_plant_opts('All', 'All');
  om('<div class="mtitle">Add Plant</div>' +
    '<form onsubmit="sub_add_plant(event)">' +
    '<div style="display:flex;align-items:center;gap:8px;margin-bottom:8px;flex-wrap:wrap">' +
    '<label style="font-size:12px;color:var(--muted);font-weight:600">Filter:</label>' +
    '<input type="text" id="pl_search" placeholder="Search plants..." oninput="filter_plants()" style="flex:1;min-width:120px;padding:5px 8px;border:1px solid #ccd5de;border-radius:4px;font-size:12px">' +
    '<select id="pl_light_filter" onchange="filter_plants()" style="width:auto">' +
    '<option value="All">Any light</option><option value="Low">Low light</option><option value="Medium">Medium light</option><option value="High">High light</option>' +
    '</select>' +
    '<select id="pl_co2_filter" onchange="filter_plants()" style="width:auto">' +
    '<option value="All">CO2: Any</option><option value="No">No CO2 needed</option><option value="Yes">CO2 required</option>' +
    '</select>' +
    '<select id="pl_pos_filter" onchange="filter_plants()" style="width:auto">' +
    '<option value="All">Any position</option><option value="Foreground">Foreground</option><option value="Midground">Midground</option><option value="Background">Background</option><option value="Floating">Floating</option><option value="Emersed">Emersed</option>' +
    '</select>' +
    '</div>' +
    fg('Plant Species', '<select name="pid" onchange="upd_plant_form(this)">' + popts + '</select>') +
    '<div id="pl_info_row" class="cfg-box" style="margin-bottom:10px"><div id="pl_req"></div></div>' +
    '<div id="pl_cname_row" style="display:none;margin-bottom:10px">' +
    fg('Custom Name', '<input type="text" name="cname" id="pl_cname" placeholder="Enter plant name">') +
    '</div>' +
    '<div class="frow">' +
    fg('Quantity', '<input type="number" name="qty" value="1" min="1">') +
    fg('Date Added', '<input type="date" name="added" value="' + td + '">') +
    '</div>' +
    fg('Notes', '<input type="text" name="notes" placeholder="Optional">') +
    '<div class="mact"><button type="button" class="btn bg" onclick="cm()">Cancel</button><button type="submit" class="btn bp">Add</button></div>' +
    '</form>');
  var sel_el = document.querySelector("#mb select[name=pid]");
  if (sel_el) upd_plant_form(sel_el);
}
function sub_add_plant(e) {
  e.preventDefault(); var f = e.target;
  var pid = f.pid.value;
  if (pid === '_custom') {
    var pname = f.cname.value.trim();
    if (!pname) { alert('Please enter a plant name.'); return; }
    add_plant(at(), '', pname, f.qty.value, f.added.value, f.notes.value);
  } else {
    add_plant(at(), pid, _pl[pid] ? _pl[pid].name : pid, f.qty.value, f.added.value, f.notes.value);
  }
  cm(); r_life();
}

// ===== LIVESTOCK MODAL =====
function upd_stk_qty() { var s = document.querySelector('#mb select[name=sid]'); if (s) upd_stock_compat(s); }
function upd_gender_qty() {
  var m_el = document.querySelector('#mb input[name=male]');
  var f_el = document.querySelector('#mb input[name=female]');
  var m = m_el ? (parseInt(m_el.value) || 0) : 0;
  var f = f_el ? (parseInt(f_el.value) || 0) : 0;
  if (m > 0 || f > 0) {
    var qty_el = document.querySelector('#mb input[name=qty]');
    if (qty_el) { qty_el.value = m + f; upd_stk_qty(); }
  }
  chk_gender_qty_warn();
}
function chk_gender_qty_warn() {
  var m_el = document.querySelector('#mb input[name=male]');
  var f_el = document.querySelector('#mb input[name=female]');
  var qty_el = document.querySelector('#mb input[name=qty]');
  var warn_el = document.getElementById('gender_qty_warn');
  if (!warn_el || !qty_el) return;
  var m = m_el ? (parseInt(m_el.value) || 0) : 0;
  var f = f_el ? (parseInt(f_el.value) || 0) : 0;
  var qty = parseInt(qty_el.value) || 0;
  if ((m > 0 || f > 0) && m + f !== qty) {
    warn_el.textContent = m + 'M + ' + f + 'F = ' + (m+f) + ', but Quantity is ' + qty + '. They must match.';
    warn_el.style.display = '';
  } else {
    warn_el.style.display = 'none';
  }
}
function upd_stock_compat(sel) {
  var sid = sel.value, d = ld(), tid = at(), salt = is_salt(tid), reef = is_reef(tid);
  var sp_all = get_sp(d, tid);
  var result_el = document.getElementById('stk_compat');
  var custom_el = document.getElementById('stk_custom_fields');
  if (custom_el) custom_el.style.display = (sid === '_custom' && !salt) ? 'block' : 'none';
  var gender_row_el = document.getElementById('stk_gender_row');
  if (gender_row_el) gender_row_el.style.display = (sid === '_custom' || (sp_all[sid] && sp_all[sid].breeds)) ? '' : 'none';
  if (!result_el) return;
  if (sid === '_custom' || !sp_all[sid]) { result_el.innerHTML = ''; return; }
  var new_sp = sp_all[sid], parts = [];

  // Difficulty level warning
  if (new_sp.level !== 'Beginner') {
    var lc = new_sp.level === 'Advanced' ? 'var(--danger)' : 'var(--warn)';
    parts.push('<div style="color:' + lc + ';font-size:12px;font-weight:700">&#x26A0; ' + new_sp.level + ' species</div>');
    if (new_sp.hard_reason) {
      parts.push('<div style="color:' + lc + ';font-size:12px;margin-top:2px">' + esc(new_sp.hard_reason) + '</div>');
    }
  }

  // Reef-safe check for salt tanks
  if (salt && new_sp.reef_safe === false) {
    parts.push('<div style="color:var(--danger);font-size:12px;font-weight:700;margin-top:2px">&#x1F6AB; Not reef safe — will eat corals and invertebrates. FOWLR only.</div>');
  } else if (salt && new_sp.reef_safe === 'with_caution') {
    parts.push('<div style="color:var(--warn);font-size:12px;font-weight:700;margin-top:2px">&#x26A0; Reef safe with caution — may nip corals or eat invertebrates. Monitor closely.</div>');
  }

  // Coral requires reef tank
  if (salt && new_sp.type === 'coral' && !reef) {
    parts.push('<div style="color:var(--warn);font-size:12px;font-weight:700;margin-top:2px">&#x1FAB8; Corals require a Reef tank setup. This is a FOWLR tank.</div>');
  }

  // M:F ratio guidance
  if (new_sp.breed_cond && new_sp.breed_cond.ratio) {
    parts.push('<div style="color:var(--mid);font-size:12px;margin-top:2px">&#x2642; Recommended M:F ratio: <strong>' + esc(new_sp.breed_cond.ratio) + '</strong></div>');
  }

  // Minimum group size
  if (new_sp.min_fish && new_sp.min_fish > 1) {
    var qty_el = document.querySelector('#mb input[name=qty]');
    var qty_val = qty_el ? (parseInt(qty_el.value) || 1) : 1;
    if (qty_val < new_sp.min_fish) {
      parts.push('<div style="color:var(--warn);font-size:12px;font-weight:700;margin-top:2px">&#x1F41F; Keep at least ' + new_sp.min_fish + ' — ' + esc(new_sp.name) + ' needs a group</div>');
    }
  }

  // Min tank size
  var tank = d.tanks.find(function(t){ return t.id === tid; });
  if (tank && new_sp.min_gal && tank.gallons < new_sp.min_gal) {
    parts.push('<div style="color:var(--danger);font-size:12px;font-weight:700;margin-top:2px">&#x1F4CF; Tank too small: needs ' + d_v(new_sp.min_gal) + ' ' + v_lbl() + ' min, yours is ' + d_v(tank.gallons) + ' ' + v_lbl() + '</div>');
  }

  // Room temperature compatibility
  if (tank && tank.room_tmin != null) {
    var rt_min = tank.room_tmin, rt_max = tank.room_tmax;
    var too_cold = rt_min < new_sp.tmin;
    var too_hot  = rt_max != null && rt_max > new_sp.tmax;
    if (too_hot) {
      parts.push('<div style="color:var(--danger);font-size:12px;font-weight:700;margin-top:2px">' +
        '&#x1F321; Room too hot: your max (' + d_t(rt_max) + t_lbl() + ') exceeds this fish max (' + d_t(new_sp.tmax) + t_lbl() + '). Needs a chiller or AC.</div>');
    } else if (too_cold) {
      parts.push('<div style="color:var(--warn);font-size:12px;margin-top:2px">' +
        '&#x1F321; Heater required: room min (' + d_t(rt_min) + t_lbl() + ') is below this fish minimum (' + d_t(new_sp.tmin) + t_lbl() + ').</div>');
    } else {
      parts.push('<div style="color:var(--ok);font-size:12px;margin-top:2px">' +
        '&#x2713; Fits your room temperature (' + d_t(rt_min) + '-' + (rt_max != null ? d_t(rt_max) : '?') + t_lbl() + ') — no heater needed.</div>');
    }
  }

  // Compatibility with existing stock
  var existing = d.stock.filter(function(s){ return s.tank_id === tid; });
  if (!existing.length) {
    parts.push('<div style="color:var(--muted);font-size:12px">First livestock — no compatibility check needed.</div>');
  } else {
    // Deduplicate by species_id — same species added multiple times should only warn once
    var _seen_sids = {};
    var unique_existing = existing.filter(function(s) {
      if (_seen_sids[s.species_id]) return false;
      _seen_sids[s.species_id] = true;
      return true;
    });
    var conflicts = [];
    unique_existing.forEach(function(s) {
      var sp = sp_all[s.species_id]; if (!sp) return;
      var iss = [], beh_reason = null;
      if (Math.max(new_sp.tmin,sp.tmin) > Math.min(new_sp.tmax,sp.tmax)) iss.push('temp');
      if (Math.max(new_sp.pmin,sp.pmin) > Math.min(new_sp.pmax,sp.pmax)) iss.push('pH');
      if (Math.max(new_sp.gmin,sp.gmin) > Math.min(new_sp.gmax,sp.gmax)) iss.push(salt ? 'salinity' : 'hardness');
      beh_reason = behavior_incompat(sid, new_sp, s.species_id, sp);
      if (iss.length || beh_reason) conflicts.push({name: sp.name, params: iss, beh: beh_reason});
    });
    if (conflicts.length) {
      conflicts.forEach(function(c) {
        var msg = '<strong>' + esc(c.name) + '</strong>';
        if (c.params.length) msg += ' — parameter conflict: ' + c.params.join(', ');
        if (c.beh) msg += '<br><span style="color:var(--danger)">' + esc(c.beh) + '</span>';
        parts.push('<div style="color:var(--danger);font-size:12px;margin-top:4px">&#x26A0; ' + msg + '</div>');
      });
    } else {
      parts.push('<div style="color:var(--ok);font-size:12px;font-weight:700">&#x2713; Compatible with all current livestock</div>');
    }
    // Predation risk — catches pairs not covered by explicit incompat entries
    var new_size = new_sp.size_in || 0;
    if (new_sp.inv) {
      unique_existing.forEach(function(s) {
        var sp = sp_all[s.species_id]; if (!sp || !sp.eats_inv) return;
        if (!conflicts.some(function(c){ return c.name === sp.name; }))
          parts.push('<div style="color:var(--danger);font-size:12px;margin-top:4px">&#x1F9A0; ' + esc(sp.name) + ' in this tank may eat invertebrates — risk to ' + esc(new_sp.name) + '</div>');
      });
    }
    if (new_sp.eats_inv) {
      unique_existing.forEach(function(s) {
        var sp = sp_all[s.species_id]; if (!sp || !sp.inv) return;
        if (!conflicts.some(function(c){ return c.name === sp.name; }))
          parts.push('<div style="color:var(--danger);font-size:12px;margin-top:4px">&#x1F9A0; ' + esc(sp.name) + ' in this tank — ' + esc(new_sp.name) + ' may eat them</div>');
      });
    }
    if (!new_sp.inv && new_size > 0 && new_size < 2) {
      unique_existing.forEach(function(s) {
        var sp = sp_all[s.species_id]; if (!sp || sp.inv || !sp.size_in || sp.type !== 'Fish') return;
        if (sp.size_in >= new_size * 4 && !conflicts.some(function(c){ return c.name === sp.name; }))
          parts.push('<div style="color:var(--warn);font-size:12px;margin-top:4px">&#x26A0; ' + esc(sp.name) + ' (' + sp.size_in + '") is much larger — may eat ' + esc(new_sp.name) + ' (' + new_size + '")</div>');
      });
    }
  }

  result_el.innerHTML = parts.join('');
}
function build_stock_opts(level_filter, heater_filter, type_filter, search) {
  var d = ld(), tid = at(), salt = is_salt(tid), reef = is_reef(tid);
  var sp_all = get_sp(d, tid);
  var tank = d.tanks.find(function(t){ return t.id === tid; });
  var rt_min = tank && tank.room_tmin != null ? tank.room_tmin : null;
  var q = search ? search.toLowerCase() : '';
  var filtered = Object.keys(sp_all)
    .filter(function(k) {
      var sp = sp_all[k];
      if (!q && level_filter && level_filter !== 'All' && sp.level !== level_filter) return false;
      if (!salt && rt_min != null && heater_filter === 'no_heater' && rt_min < sp.tmin) return false;
      if (!salt && rt_min != null && heater_filter === 'heater_req' && rt_min >= sp.tmin) return false;
      if (type_filter && type_filter !== 'All') {
        if (salt) {
          if (sp.type !== type_filter.toLowerCase()) return false;
        } else {
          if (sp.type !== type_filter) return false;
        }
      }
      if (q && sp.name.toLowerCase().indexOf(q) === -1) return false;
      return true;
    })
    .sort(function(a,b){ return sp_all[a].name.localeCompare(sp_all[b].name); });
  if (salt) {
    var fish_opts = filtered.filter(function(k){ return sp_all[k].type === 'fish'; });
    var coral_opts = filtered.filter(function(k){ return sp_all[k].type === 'coral'; });
    var invert_opts = filtered.filter(function(k){ return sp_all[k].type === 'invert'; });
    function mk_opt(k) {
      var sp = sp_all[k];
      var rs = sp.reef_safe === true ? ' \xB7 reef safe' : sp.reef_safe === false ? ' \xB7 FOWLR only' : ' \xB7 w/caution';
      var lvl = sp.level === 'Intermediate' ? ' ★★' : sp.level === 'Advanced' ? ' ★★★' : '';
      return '<option value="' + k + '">' + sp.name + ' (' + rs + lvl + ')</option>';
    }
    return (fish_opts.length ? '<optgroup label="Fish">' + fish_opts.map(mk_opt).join('') + '</optgroup>' : '') +
           (coral_opts.length ? '<optgroup label="Corals">' + coral_opts.map(mk_opt).join('') + '</optgroup>' : '') +
           (invert_opts.length ? '<optgroup label="Invertebrates">' + invert_opts.map(mk_opt).join('') + '</optgroup>' : '');
  }
  var opts = filtered.map(function(k) {
      var sp = sp_all[k], bl = sp.bioload, bl_lbl = bl <= 1 ? 'Low' : bl <= 3 ? 'Med' : 'High';
      var lvl = sp.level === 'Intermediate' ? ' ★★' : sp.level === 'Advanced' ? ' ★★★' : '';
      var heat_tag = rt_min != null ? (rt_min >= sp.tmin ? ' \xB7 no heater' : ' \xB7 heater') : '';
      var custom_tag = sp.custom ? ' \xB7 custom' : '';
      return '<option value="' + k + '">' + sp.name + ' (' + (sp.type||'Fish') + ' \xB7 Bioload: ' + bl_lbl + lvl + heat_tag + custom_tag + ')</option>';
    }).join('');
  return opts + '<option value="_custom">+ Not in the list? Define custom species...</option>';
}

function filter_stock_all() {
  var level_sel  = document.querySelector('#mb select[name=level_f]');
  var heater_sel = document.querySelector('#mb select[name=heater_f]');
  var type_sel   = document.getElementById('sp_type_filter');
  var search_el  = document.getElementById('sp_search');
  var lf = level_sel  ? level_sel.value  : 'All';
  var hf = heater_sel ? heater_sel.value : 'All';
  var tf = type_sel   ? type_sel.value   : 'All';
  var q  = search_el  ? search_el.value  : '';
  var species_sel = document.querySelector('#mb select[name=sid]');
  if (!species_sel) return;
  species_sel.innerHTML = build_stock_opts(lf, hf, tf, q);
  upd_stock_compat(species_sel);
}

function do_add_stock() {
  var td = today_str(), d = ld(), tid = at();
  var tank = d.tanks.find(function(t){ return t.id === tid; });
  var recent = d.stock.filter(function(s) {
    if (s.tank_id !== tid) return false;
    return Math.floor((Date.now() - new Date(s.added_date + 'T00:00:00').getTime()) / 86400000) < 14;
  });
  var speed_warn = recent.length ? '<div style="background:#fef3d5;border-radius:6px;padding:8px 10px;font-size:12px;color:#8a5a00;margin-bottom:10px">&#x26A0; You added livestock within the last 14 days. Adding more too quickly can spike ammonia. Consider waiting a bit longer.</div>' : '';
  var heater_row = (tank && tank.room_tmin != null)
    ? '<select name="heater_f" onchange="filter_stock_heater(this)" style="width:auto">' +
      '<option value="All">All temps</option>' +
      '<option value="no_heater">No heater needed</option>' +
      '<option value="heater_req">Heater required</option>' +
      '</select>'
    : '';
  om('<div class="mtitle">Add Livestock</div>' +
    speed_warn +
    '<form onsubmit="sub_add_stock(event)">' +
    '<div style="display:flex;align-items:center;gap:8px;margin-bottom:8px;flex-wrap:wrap">' +
    '<label style="font-size:12px;color:var(--muted);font-weight:600">Filter:</label>' +
    '<input type="text" id="sp_search" placeholder="Search species..." oninput="filter_stock_all()" style="flex:1;min-width:120px;padding:5px 8px;border:1px solid #ccd5de;border-radius:4px;font-size:12px">' +
    '<select id="sp_type_filter" onchange="filter_stock_all()" style="width:auto">' +
    (is_salt(at()) ?
      '<option value="All">All types</option><option value="fish">Fish</option><option value="coral">Corals</option><option value="invert">Invertebrates</option>' :
      '<option value="All">All types</option><option value="Fish">Fish</option><option value="Shrimp">Shrimp</option><option value="Snail">Snail</option><option value="Turtle">Turtle</option><option value="Amphibian">Amphibian</option>') +
    '</select>' +
    '<select name="level_f" onchange="filter_stock_level(this)" style="width:auto">' +
    '<option value="All" selected>All levels</option>' +
    '<option value="Beginner">Beginner only</option>' +
    '<option value="Intermediate">Intermediate</option>' +
    '<option value="Advanced">Advanced</option>' +
    '</select>' +
    heater_row +
    '</div>' +
    '<div class="frow">' +
    fg('Species', '<select name="sid" onchange="upd_stock_compat(this)">' + build_stock_opts('All', 'All', 'All', '') + '</select>') +
    fg('Display Name', '<input type="text" name="dname" placeholder="Leave blank for species name">') +
    '</div>' +
    '<div id="stk_compat" style="min-height:18px;margin:4px 0 0;padding:0 2px"></div>' +
    '<div id="stk_custom_fields" style="display:none;background:#f0f8ff;border:1px solid #c8dff0;border-radius:8px;padding:12px;margin:8px 0">' +
    '<div style="font-size:12px;font-weight:700;color:var(--mid);margin-bottom:10px">Define your custom species</div>' +
    '<div class="frow">' +
    fgh('Species name *', '<input type="text" name="csp_name" placeholder="e.g. Peacock Cichlid">') +
    fgh('Type', '<select name="csp_type"><option value="Fish">Fish</option><option value="Shrimp">Shrimp</option><option value="Snail">Snail</option><option value="Crab">Crab</option><option value="Amphibian">Amphibian</option><option value="Other">Other</option></select>') +
    '</div>' +
    '<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px">' +
    fgh('Temp min (\xB0F)', '<input type="number" name="csp_tmin" step="0.1" placeholder="72">') +
    fgh('Temp max (\xB0F)', '<input type="number" name="csp_tmax" step="0.1" placeholder="82">') +
    fgh('pH min', '<input type="number" name="csp_pmin" step="0.1" placeholder="6.5">') +
    fgh('pH max', '<input type="number" name="csp_pmax" step="0.1" placeholder="7.5">') +
    fgh('GH min (dGH)', '<input type="number" name="csp_gmin" step="0.1" placeholder="4">') +
    fgh('GH max (dGH)', '<input type="number" name="csp_gmax" step="0.1" placeholder="12">') +
    fgh('Adult size (in)', '<input type="number" name="csp_size" step="0.1" placeholder="2">') +
    fgh('Min tank (gal)', '<input type="number" name="csp_mingal" placeholder="10">') +
    '</div>' +
    '<div class="frow">' +
    fgh('Bioload', '<select name="csp_bioload"><option value="1">1 — Very low</option><option value="2" selected>2 — Low</option><option value="3">3 — Medium</option><option value="4">4 — High</option><option value="5">5 — Very high</option></select>') +
    fgh('Care level', '<select name="csp_level"><option value="Beginner">Beginner</option><option value="Intermediate">Intermediate</option><option value="Advanced">Advanced</option></select>') +
    '</div>' +
    '<div class="frow">' +
    fgh('Swimming zone', '<select name="csp_zone"><option value="mid">Mid-water</option><option value="surface">Surface</option><option value="bottom">Bottom</option><option value="all">All levels</option></select>') +
    fgh('Activity level', '<select name="csp_activity"><option value="medium">Medium</option><option value="low">Low</option><option value="high">High</option></select>') +
    '</div>' +
    '</div>' +
    '<div class="frow">' +
    fg('Quantity', '<input type="number" name="qty" value="1" min="1" oninput="upd_stk_qty();chk_gender_qty_warn()">') +
    fg('Date Added', '<input type="date" name="added" value="' + td + '">') +
    '</div>' +
    '<div id="stk_gender_row" style="display:none"><div class="frow">' +
    fg('Gender (optional)', '<div style="display:flex;gap:8px;align-items:center"><input type="number" name="male" min="0" placeholder="Males" style="width:80px" oninput="upd_gender_qty()"><span style="color:var(--muted)">M /</span><input type="number" name="female" min="0" placeholder="Females" style="width:80px" oninput="upd_gender_qty()"><span style="color:var(--muted)">F</span></div>') +
    '</div></div>' +
    '<div id="gender_qty_warn" style="display:none;background:#fde0e0;border-radius:5px;padding:6px 10px;font-size:12px;color:#a01818;margin-bottom:6px"></div>' +
    fg('Notes', '<input type="text" name="notes" placeholder="Optional">') +
    '<div style="background:#fef3d5;border-radius:6px;padding:8px 10px;font-size:12px;color:#8a5a00;margin:10px 0"><strong>&#x1F41F; Acclimation:</strong> Float the sealed bag in your tank for 15-20 min to equalise temperature. Then add a small cup of tank water to the bag every 5 minutes for 30 minutes. Net the fish out — do not pour store water into your tank.</div>' +
    '<div style="background:#e8f4fb;border-radius:6px;padding:8px 10px;font-size:12px;color:#1a5a7a;margin-bottom:10px"><strong>&#x1F4A1; Quarantine tip:</strong> Ideally quarantine new fish in a separate tank for 2-4 weeks before adding to your main tank. This prevents disease from spreading to existing livestock.</div>' +
    fgh('Cost (' + (get_pref().currency || '₹') + ') <span style="font-weight:400;color:var(--muted)">(optional)</span>', '<input type="number" name="cost" min="0" step="0.01" placeholder="0.00">') +
    '<div class="mact"><button type="button" class="btn bg" onclick="cm()">Cancel</button><button type="submit" class="btn bp">Add</button></div>' +
    '</form>');
  var sel_el = document.querySelector('#mb select[name=sid]');
  if (sel_el) upd_stock_compat(sel_el);
}
function sub_add_stock(e) {
  e.preventDefault(); var f = e.target;
  var tid = at(), d_local = ld();
  var tank_local = d_local.tanks.find(function(t){ return t.id === tid; });
  var is_qt_tank = !!(tank_local && tank_local.is_qt);
  var sid = f.sid.value;
  var new_id;
  if (sid === '_custom') {
    var cname = f.csp_name.value.trim();
    if (!cname) { alert('Please enter a species name.'); return; }
    sid = 'custom_' + gid();
    add_custom_sp(sid, cname, f.csp_type.value, f.csp_tmin.value, f.csp_tmax.value,
      f.csp_pmin.value, f.csp_pmax.value, f.csp_gmin.value, f.csp_gmax.value,
      f.csp_size.value, f.csp_mingal.value, f.csp_bioload.value, f.csp_level.value, '', f.csp_zone.value, f.csp_activity.value);
    new_id = add_stock(tid, sid, cname, f.qty.value, f.added.value, f.notes.value, '', '', f.cost ? f.cost.value : '');
  } else {
    var m = f.male ? (parseInt(f.male.value) || 0) : 0;
    var fm = f.female ? (parseInt(f.female.value) || 0) : 0;
    var qty = parseInt(f.qty.value) || 1;
    if ((m > 0 || fm > 0) && m + fm !== qty) {
      alert(m + 'M + ' + fm + 'F = ' + (m+fm) + ', but Quantity is ' + qty + '. Please make them match.');
      return;
    }
    new_id = add_stock(tid, sid, f.dname.value, qty, f.added.value, f.notes.value, f.male ? f.male.value : '', f.female ? f.female.value : '', f.cost ? f.cost.value : '');
  }
  if (is_qt_tank && new_id) {
    var d2 = ld();
    d2.stock = d2.stock.map(function(s){ return s.id === new_id ? Object.assign({}, s, {qt_start:today_str(), qt_days:28}) : s; });
    sv(d2);
  }
  cm(); r_life();
}


// ===== HOW TO TAB =====
function r_howto() {
  var el = document.getElementById('p-howto');
  if (!el) return;
  var salt = is_salt(at()), reef = is_reef(at());
  var h = '';

  // ── PART 1 header ──
  h += '<div style="background:linear-gradient(135deg,var(--deep),var(--mid));color:#fff;border-radius:10px;padding:20px 22px;margin-bottom:18px">' +
       '<div style="font-size:18px;font-weight:700;margin-bottom:4px">Part 1 &mdash; Starting and Running a ' + (salt ? 'Saltwater' : 'Freshwater') + ' Aquarium</div>' +
       '<div style="font-size:13px;opacity:.85">The right order matters. Follow these five stages and your tank will thrive from day one.</div>' +
       '</div>';

  // ── Step tracker bar ──
  var stage_labels = salt ? ['Setup','Nitrogen Cycle','Cleaner Crew','Add Fish','Routine Care'] : ['Setup','Nitrogen Cycle','Cleaner Crew','Add Fish','Routine Care'];
  h += '<div style="display:flex;gap:0;margin-bottom:20px;border-radius:8px;overflow:hidden">';
  stage_labels.forEach(function(s, i) {
    var bg = ['#1a6b8a','#4db8d4','#e8a838','#3ab87a','#6b7280'][i];
    h += '<div style="flex:1;background:' + bg + ';color:#fff;text-align:center;padding:8px 4px;font-size:11px;font-weight:600">' +
         '<div style="font-size:16px">' + ['&#x1F4E6;','&#x1F9EA;','&#x1F40C;','&#x1F420;','&#x1F504;'][i] + '</div>' + s + '</div>';
  });
  h += '</div>';

  // helper: step card
  function step(num, color, icon, title, sub, body) {
    return '<div class="card" style="border-left:4px solid ' + color + ';margin-bottom:14px">' +
           '<div style="display:flex;align-items:center;gap:10px;margin-bottom:10px">' +
           '<div style="background:' + color + ';color:#fff;border-radius:50%;width:28px;height:28px;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:13px;flex-shrink:0">' + num + '</div>' +
           '<div><div style="font-size:15px;font-weight:700">' + icon + ' ' + title + '</div>' +
           '<div style="font-size:12px;color:var(--muted)">' + sub + '</div></div></div>' +
           body + '</div>';
  }

  function bullets(items) {
    var r = '<ul style="margin:0;padding-left:18px">';
    items.forEach(function(i){ r += '<li style="font-size:13px;margin-bottom:5px">' + i + '</li>'; });
    return r + '</ul>';
  }

  function warn_box(txt) {
    return '<div style="background:#fde0e0;border-left:3px solid var(--danger);border-radius:0 6px 6px 0;padding:8px 12px;margin-top:10px;font-size:12px;color:#a01818;font-weight:600">&#x26A0; ' + txt + '</div>';
  }

  function tip_box(txt) {
    return '<div style="background:#e8f4fd;border-left:3px solid #4db8d4;border-radius:0 6px 6px 0;padding:8px 12px;margin-top:10px;font-size:12px;color:#0a2342">&#x1F4A1; ' + txt + '</div>';
  }

  function ok_box(txt) {
    return '<div style="background:#eaf8f1;border-left:3px solid var(--ok);border-radius:0 6px 6px 0;padding:8px 12px;margin-top:10px;font-size:12px;color:#1a5c3a;font-weight:600">&#x2705; ' + txt + '</div>';
  }

  if (salt) {
  // ── SALTWATER STAGES ──
  h += step(1, '#1a6b8a', '&#x1F4E6;', 'Tank Setup', 'Day 1 — before any water goes in',
    bullets([
      'Rinse the tank, substrate, and all decorations with <strong>clean water only</strong> — never soap',
      'Add substrate: fine sand (1&ndash;2 inches) for natural look, or bare bottom for easier cleaning',
      'Place live rock (1&ndash;1.5 lbs per gallon) for filtration and biological surface area',
      'Fill with <strong>RODI water</strong> (reverse osmosis deionized) — never tap water for saltwater tanks',
      'Mix reef salt to <strong>1.025 SG (35 ppt)</strong> and let dissolve fully before turning on equipment',
      'Install protein skimmer, return pump, heater, and lights',
      'Set heater to 77&ndash;78°F (25&ndash;26°C) and let temperature stabilise for 24 hours',
    ]) +
    warn_box('Never use tap water in a saltwater tank. Chlorine and phosphates from tap water stress marine life and fuel algae. Always use RODI water.') +
    tip_box('Allow the saltwater to mix for at least 24 hours with a powerhead running before testing salinity. Salt needs time to fully dissolve and equilibrate.')
  );

  h += step(2, '#4db8d4', '&#x1F9EA;', 'The Nitrogen Cycle', 'Weeks 2&ndash;8 — the most important phase',
    '<p style="font-size:13px;margin:0 0 10px">Same biology as freshwater — ammonia from waste converts to nitrite then nitrate. Live rock naturally seeds nitrifying bacteria and dramatically speeds the cycle.</p>' +
    bullets([
      '<strong>Fishless (recommended):</strong> add pure ammonia to 2 ppm or use a small piece of raw shrimp as the ammonia source. Remove shrimp once ammonia spikes.',
      '<strong>Bacteria supplement:</strong> dose Microbacter7 or Dr. Tim One &amp; Only to seed the cycle — reduces time to 2&ndash;3 weeks.',
      'Test NH3, NO2, and NO3 every 2 days. Log every result in this app.',
      'Cycle is complete when NH3 and NO2 drop to 0 within 24 hours of dosing, and NO3 is detectable.',
      (reef ? 'Reef target: do a large water change to bring nitrate <strong>below 5 ppm</strong> before adding corals.' : 'FOWLR target: bring nitrate below 20 ppm before adding fish.'),
    ]) +
    warn_box('Never do large water changes during the cycle — you wash away the bacteria you are growing. Only intervene if ammonia exceeds 4 ppm.') +
    tip_box('Cycle completes faster at 78°F with live rock. Seed with cured live rock from a healthy established tank for a 1-week cycle.')
  );

  h += step(3, '#e8a838', '&#x1F40C;', 'Introduce the Cleaner Crew', 'After the cycle is complete',
    '<p style="font-size:13px;margin:0 0 10px">A <strong>clean-up crew (CUC)</strong> is essential in saltwater tanks. They consume algae, detritus, leftover food, and cyano, keeping the substrate and glass clean.</p>' +
    '<div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;margin-bottom:10px">' +
    [
      ['&#x1F40C;','Turbo Snails','Heavy-duty glass scrapers. 1 per 5 gal.'],
      ['&#x1F40C;','Nassarius Snails','Sand sifters. Bury during the day, emerge to scavenge.'],
      ['&#x1F9A0;','Hermit Crabs','Blue or scarlet leg. Keep shell supply available.'],
      ['&#x1F990;','Cleaner Shrimp','Removes parasites from fish. Hardy and peaceful.'],
      ['&#x1F422;','Trochus Snail','Can right themselves (unlike Astrea). Great glass cleaners.'],
    ].map(function(e){
      return '<div style="background:#f5f8fb;border-radius:6px;padding:8px 10px;font-size:12px">' +
             '<div style="font-size:18px">' + e[0] + '</div>' +
             '<div style="font-weight:600">' + e[1] + '</div>' +
             '<div style="color:var(--muted);margin-top:2px">' + e[2] + '</div></div>';
    }).join('') +
    '</div>' +
    bullets([
      'Add CUC animals 1&ndash;2 at a time before any fish',
      'Drip acclimate all new additions for 30&ndash;45 minutes — salinity shock is lethal',
      'Wait 1 week before adding any fish',
    ]) +
    tip_box('A good CUC combination: 1 turbo snail + 2 nassarius snails + 1 hermit crab per 10 gallons as a starting ratio.')
  );

  h += step(4, '#3ab87a', '&#x1F420;', 'Introduce Your Fish', '1&ndash;2 weeks after the cleaner crew',
    '<p style="font-size:13px;margin:0 0 10px">Marine fish are far more sensitive to sudden salinity and temperature changes than freshwater fish. Drip acclimation is not optional.</p>' +
    bullets([
      '<strong>Drip acclimation:</strong> place fish in a bucket with their bag water. Use airline tubing to drip tank water at 2&ndash;3 drops per second for 45&ndash;60 minutes before netting them in.',
      '<strong>Add 1&ndash;2 fish at a time</strong> maximum — even large tanks can only handle slow stocking.',
      '<strong>FOWLR:</strong> start with hardy fish (clownfish, damsels, chromis) and wait 2 weeks between additions.',
      (reef ? '<strong>Reef:</strong> add peaceful fish first (clownfish, gobies, cardinals). Avoid fish that nip corals (some angelfish, butterflies) until the reef is established.' : ''),
      'Quarantine new fish in a separate tank for 2&ndash;4 weeks to prevent disease spread.',
      'Test NH3 and NO2 48 hours after each addition to confirm the cycle is holding.',
    ].filter(function(x){ return !!x; })) +
    warn_box('Never pour pet store bag water into your tank. Bag water from pet stores may contain ich, velvet, or other pathogens. Net the fish out.') +
    ok_box('Use the Recommendations tab to check that all your species are compatible before you buy.') +
    tip_box('Quarantine is not optional in saltwater. Marine ich (Cryptocaryon) and velvet (Amyloodinium) can wipe out a full tank within days and cannot be treated inside a display reef. Run a bare-bottom QT tank whenever you are stocking new fish. The standard protocol is copper-based medication (Cupramine) for 30 days at a therapeutic level. In this app, create a second tank and mark it as Quarantine in its settings &mdash; the app tracks the countdown and notifies you when the fish is ready to move.')
  );

  h += step(5, '#6b7280', '&#x1F504;', 'Routine Maintenance', 'Ongoing — what keeps a reef healthy long-term',
    '<div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">' +
    [
      ['Every 2&ndash;3 days','#4db8d4','&#x1F9EA; Test salinity (refractometer)<br>&#x1F9EA; Test NH3, NO2, NO3, pH<br>&#x1F4CA; Log all readings in this app'],
      ['Weekly','#1a6b8a','&#x1F4A7; 10&ndash;15% water change with fresh salt mix<br>&#x1FAE7; Clean glass &mdash; coralline algae can be scraped<br>&#x1F9F9; Check skimmer cup &mdash; empty as needed'],
      ['Twice a week (reef)','#8b5cf6','&#x1F9EA; Test KH, Calcium, Magnesium<br>&#x1F4CA; Log all three in this app<br>&#x1F4A1; Adjust two-part dosing if off target'],
      ['Monthly','#e8a838','&#x1F4A7; Top-off water: use RODI only (no salt)<br>&#x1F321; Check heater &mdash; accurate temp is critical<br>&#x1F9C0; Inspect return pump and powerhead for buildup'],
    ].map(function(s){
      return '<div style="border:1px solid ' + s[1] + '44;border-radius:8px;padding:12px">' +
             '<div style="font-weight:700;color:' + s[1] + ';font-size:13px;margin-bottom:8px">' + s[0] + '</div>' +
             '<div style="font-size:12px;line-height:1.8">' + s[2] + '</div></div>';
    }).join('') +
    '</div>' +
    warn_box('Always top off with RODI water only — never salt water. Evaporation removes water but leaves salt behind. Adding salt water during top-off raises salinity continuously.') +
    tip_box('The biggest maintenance mistake in saltwater is inconsistent alkalinity (KH). Swings of more than 0.5 dKH per day stress or kill corals. Dose daily or use an auto-doser.') +
    warn_box('Common saltwater diseases to watch for: small white pepper-like spots = Cryptocaryon (marine ich), gold dust film on body = Amyloodinium (velvet), frayed fins = bacterial infection. Use the Diagnose wizard in this app &mdash; tap the + button at the bottom of the screen &mdash; to get a guided identification and treatment plan.')
  );

  // ── Reef Supplementation bonus card ──
  if (reef) {
  h += '<div class="card" style="margin-bottom:14px">';
  h += '<div style="font-size:15px;font-weight:700;margin-bottom:10px">&#x1F9EA; Reef Supplementation &mdash; Ca / KH / Mg Dosing <span style="background:#8b5cf6;color:#fff;border-radius:4px;font-size:11px;padding:2px 7px;font-weight:600;margin-left:6px;vertical-align:middle">Reef</span></div>';
  h += '<p style="font-size:13px;margin:0 0 10px">Corals consume calcium (Ca), alkalinity (KH), and magnesium (Mg) continuously. Depletion is slow at first, then accelerates as coral mass grows. Test all three weekly and dose to maintain:</p>';
  h += '<div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;margin-bottom:12px">';
  h += '<div style="background:#e0f2fe;border-radius:6px;padding:10px"><div style="font-weight:700;font-size:13px;color:#0369a1">Calcium (Ca)</div><div style="font-size:12px;color:var(--muted);margin-top:3px">380&ndash;450 ppm target<br>Builds coral skeleton</div></div>';
  h += '<div style="background:#ede9fe;border-radius:6px;padding:10px"><div style="font-weight:700;font-size:13px;color:#7c3aed">Alkalinity (KH)</div><div style="font-size:12px;color:var(--muted);margin-top:3px">8&ndash;11 dKH target<br>Buffers pH, builds skeleton</div></div>';
  h += '<div style="background:#ecfdf5;border-radius:6px;padding:10px"><div style="font-weight:700;font-size:13px;color:#065f46">Magnesium (Mg)</div><div style="font-size:12px;color:var(--muted);margin-top:3px">1250&ndash;1350 ppm target<br>Stabilises Ca and KH</div></div>';
  h += '</div>';
  h += '<p style="font-size:13px;font-weight:600;margin:0 0 6px">Two-part dosing (most common method)</p>';
  h += bullets([
    '<strong>Part A</strong> (calcium chloride) and <strong>Part B</strong> (sodium bicarbonate) are dosed daily in equal amounts',
    'Set up an auto-doser or add manually at the same time each day for consistent levels',
    'Adjust dose weekly based on test results — never raise by more than 0.5 dKH or 20 ppm Ca per day',
    'Use the Additives section in Equipment &amp; Life to track your two-part reservoirs',
  ]);
  h += warn_box('Never dose Ca and KH at the same time in a concentrated form — they react and precipitate. Separate by at least 30 minutes or dilute heavily before dosing.');
  h += tip_box('Kalkwasser (calcium hydroxide) is a classic all-in-one method: it replenishes both Ca and KH while also precipitating phosphate. Add it to your ATO reservoir for passive daily dosing.');
  h += '</div>';
  }

  } else {
  // ── FRESHWATER STAGES ──
  // Step 1: Setup
  h += step(1, '#1a6b8a', '&#x1F4E6;', 'Tank Setup', 'Day 1 — before any water goes in',
    bullets([
      'Rinse the tank, substrate, and all decorations with <strong>clean water only</strong> — never soap or detergent',
      'Add substrate (2-3 inches for planted tanks, 1 inch for bare-bottom)',
      'Place decorations, driftwood, or rocks',
      'Fill slowly — put a plate on the substrate and pour onto it to avoid clouding',
      'Add <strong>dechlorinator</strong> to the water before or immediately after filling (e.g. Seachem Prime)',
      'Install and start the <strong>filter and heater</strong>',
      'Set heater to your target species temperature and let it stabilise for 24 hours',
    ]) +
    warn_box('Do not add fish or cycle starter yet. Let the water temperature and chemistry settle for 24 hours first.') +
    tip_box('Tap water contains chlorine and chloramine that kill beneficial bacteria. Always dechlorinate before the filter starts, so you protect the good bacteria from day one.')
  );

  // Step 2: Nitrogen Cycle
  h += step(2, '#4db8d4', '&#x1F9EA;', 'The Nitrogen Cycle', 'Weeks 1&ndash;6 — the most important phase',
    '<p style="font-size:13px;margin:0 0 10px">Fish waste and uneaten food produce <strong>ammonia (NH3)</strong> — toxic to fish. Beneficial bacteria in your filter convert it first to <strong>nitrite (NO2)</strong>, then to the less-harmful <strong>nitrate (NO3)</strong>. A fully cycled tank does this conversion automatically and constantly.</p>' +
    '<p style="font-size:13px;font-weight:600;margin:0 0 8px">The four phases:</p>' +
    '<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:10px">' +
    ['NH3 spikes — bacteria start colonising the filter|#e8a838',
     'NO2 spikes — first bacteria are established|#e05252',
     'NH3 and NO2 both falling — almost done|#f59e0b',
     'NH3 = 0, NO2 = 0, NO3 detectable — cycled!|#3ab87a'].map(function(s,i){
      var parts = s.split('|');
      return '<div style="background:' + parts[1] + '18;border:1px solid ' + parts[1] + '44;border-radius:6px;padding:8px 10px;font-size:12px">' +
             '<span style="font-weight:700;color:' + parts[1] + '">Phase ' + (i+1) + ':</span> ' + parts[0] + '</div>';
    }).join('') +
    '</div>' +
    '<p style="font-size:13px;font-weight:600;margin:0 0 6px">How to start the cycle:</p>' +
    bullets([
      '<strong>Fishless (recommended):</strong> add pure ammonia (no surfactants) to 2&ndash;4 ppm. Re-dose to 2 ppm each time it drops to 0.',
      '<strong>Fish-in:</strong> add 1&ndash;2 very hardy fish (danios, guppies). Dose Seachem Prime daily to detoxify NH3 and NO2. Do 25% water changes when NH3 or NO2 exceeds 1 ppm.',
      'Test <strong>every 2 days</strong>. Log every result in this app.',
      'Cycle is complete when NH3 and NO2 both hit 0 within 24 hours of dosing, and NO3 is detectable.',
      'Then do a 30&ndash;50% water change to flush accumulated nitrates before adding livestock.',
    ]) +
    warn_box('Never do large water changes during the cycle — you will wash away the bacteria you are growing. Small changes only if NH3 or NO2 exceed 2 ppm.') +
    tip_box('Seeding the filter with media or gravel from an established tank cuts the cycle time from 6 weeks to as little as 1&ndash;2 weeks.')
  );

  // Step 3: Cleaner Crew
  h += step(3, '#e8a838', '&#x1F40C;', 'Introduce the Cleaner Crew', 'After the cycle is complete',
    '<p style="font-size:13px;margin:0 0 10px">Before adding fish, put a <strong>small clean-up crew</strong> in place. They eat algae, leftover food, and detritus, keeping the tank balanced.</p>' +
    '<div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;margin-bottom:10px">' +
    [
      ['&#x1F40C;','Nerite Snails','Best algae scrapers. Cannot breed in freshwater.'],
      ['&#x1F40C;','Mystery Snails','Clean up detritus and leftover food.'],
      ['&#x1F990;','Cherry Shrimp','Scavengers. Eat biofilm and algae off plants.'],
      ['&#x1F41F;','Corydoras','Bottom cleaners. Work the substrate.'],
      ['&#x1F990;','Amano Shrimp','Strong algae eaters, especially hair algae.'],
    ].map(function(e){
      return '<div style="background:#f5f8fb;border-radius:6px;padding:8px 10px;font-size:12px">' +
             '<div style="font-size:18px">' + e[0] + '</div>' +
             '<div style="font-weight:600">' + e[1] + '</div>' +
             '<div style="color:var(--muted);margin-top:2px">' + e[2] + '</div></div>';
    }).join('') +
    '</div>' +
    bullets([
      'Add 2&ndash;3 animals at a time — do not overload the tank in one go',
      'Let them settle for <strong>1 week</strong> before adding any fish',
      'Watch for signs of stress (hiding completely, not moving) for 48 hours after adding',
    ]) +
    tip_box('Snails are great early indicators — if they stay clamped shut or stop moving within 24 hours, test your water immediately.')
  );

  // Step 4: Introduce Fish
  h += step(4, '#3ab87a', '&#x1F420;', 'Introduce Your Fish', '1&ndash;2 weeks after the cleaner crew',
    '<p style="font-size:13px;margin:0 0 10px">Adding too many fish at once spikes ammonia and can crash a new cycle. Go slowly and watch closely.</p>' +
    bullets([
      '<strong>Research first:</strong> check that temperature, pH, and GH ranges overlap for every species you plan to keep',
      '<strong>Acclimate properly:</strong> float the bag in the tank for 15 minutes, then add small amounts of tank water to the bag every 5 minutes for 30 minutes before releasing',
      '<strong>Add 2&ndash;3 fish at a time</strong>, maximum — even in large tanks',
      '<strong>Wait 2 weeks</strong> before adding the next group — your cycle needs time to catch up',
      'Test water 48 hours after each addition to confirm NH3 and NO2 stay at 0',
      'Quarantine new fish in a separate tank for 2&ndash;4 weeks if you can — prevents disease spread',
    ]) +
    warn_box('Never add fish from the pet store bag water into your tank. Net them out or tip the bag sideways and let them swim out. Store bag water can carry disease and parasites.') +
    ok_box('Use the Recommendations tab in this app to check that all your species parameters overlap before you buy.') +
    tip_box('Set up a small dedicated quarantine tank (QT) &mdash; even a 10 litre tub with a heater and sponge filter works. Keep new fish there for 2 to 4 weeks before moving them to the display tank. This one habit prevents most disease outbreaks. In this app, create a second tank and mark it as Quarantine in its settings &mdash; the app tracks the countdown and sends a reminder when quarantine is complete.')
  );

  // Step 5: Routine Maintenance
  h += step(5, '#6b7280', '&#x1F504;', 'Routine Maintenance', 'Ongoing — what keeps a tank healthy long-term',
    '<div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">' +
    [
      ['Weekly','#4db8d4','&#x1F9EA; Test water parameters — NH3, NO2, NO3, pH<br>&#x1FAE7; Wipe the inside glass<br>&#x1F4CA; Log readings in the app'],
      ['Every 1&ndash;2 weeks','#1a6b8a','&#x1F4A7; 25&ndash;30% water change<br>&#x1FA79; Gravel vacuum while draining<br>&#x1F4DD; Log the water change in Maintenance'],
      ['Monthly','#e8a838','&#x1F9F9; Rinse filter media <strong>in tank water only</strong><br>&#x1F321; Check heater accuracy with thermometer<br>&#x1F4A1; Top up fertilisers if planted'],
      ['Every 2&ndash;4 weeks','#3ab87a','&#x2702;&#xFE0F; Trim plants and remove dead leaves<br>&#x1F50D; Inspect fish for spots, torn fins, clamped fins<br>&#x1F4CB; Update the app with any new livestock'],
    ].map(function(s){
      return '<div style="border:1px solid ' + s[1] + '44;border-radius:8px;padding:12px">' +
             '<div style="font-weight:700;color:' + s[1] + ';font-size:13px;margin-bottom:8px">' + s[0] + '</div>' +
             '<div style="font-size:12px;line-height:1.8">' + s[2] + '</div></div>';
    }).join('') +
    '</div>' +
    tip_box('The single biggest mistake new fishkeepers make is skipping water changes. Even in a healthy tank, nitrates build up. Regular partial changes are the foundation of fish health.') +
    '<p style="font-size:13px;font-weight:600;margin:12px 0 6px">Feeding your fish</p>' +
    bullets([
      'Feed small amounts 1 to 2 times a day &mdash; only what your fish finish within 2 minutes',
      'Remove uneaten food after 5 minutes to prevent ammonia spikes',
      'Herbivores (Mollies, Platies, Otos) need green foods: blanched cucumber, zucchini, algae wafers',
      'Carnivores and omnivores (Bettas, Cichlids, Corydoras) do well on pellets, frozen bloodworm, and brine shrimp',
      'Fasting once a week helps prevent bloat and keeps digestion healthy',
      'Log feedings from the Life tab &mdash; the app tracks feeding frequency so you can spot missed days',
    ]) +
    warn_box('Signs of disease to check during your fortnightly inspection: white spots on body or fins (ich), clamped fins, grey or gold film (velvet), frayed or red-edged fins (fin rot), bloated belly (dropsy). Use the Diagnose wizard in this app &mdash; tap the + button at the bottom of the screen &mdash; for a guided identification and treatment plan.')
  );

  // ── CO2 for Planted Tanks (bonus card) ──
  h += '<div class="card" style="margin-bottom:14px">';
  h += '<div style="font-size:15px;font-weight:700;margin-bottom:10px">&#x1F4A8; CO2 for Planted Tanks <span style="background:#4db8d4;color:#fff;border-radius:4px;font-size:11px;padding:2px 7px;font-weight:600;margin-left:6px;vertical-align:middle">Optional</span></div>';
  h += '<p style="font-size:13px;margin:0 0 10px">Injected CO2 is not needed for low-light plants (Anubias, Java Fern, mosses) but significantly speeds growth for demanding plants (Rotala, Ludwigia, HC Cuba). Plants use CO2 and light together &mdash; more CO2 means faster plant growth and less algae.</p>';
  h += '<p style="font-size:13px;font-weight:600;margin:0 0 6px">Monitoring dissolved CO2 &mdash; the drop checker</p>';
  h += '<p style="font-size:13px;margin:0 0 10px">A <strong>CO2 drop checker</strong> is a small glass bulb that hangs inside the tank, filled with 4 dKH reference water and bromothymol blue pH indicator. The colour shows the dissolved CO2 level:</p>';
  h += '<div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;margin-bottom:12px">';
  h += '<div style="background:#dbeafe;border-radius:6px;padding:10px;text-align:center"><div style="font-size:20px;margin-bottom:4px">&#x1F535;</div><div style="font-weight:700;font-size:13px;color:#1e40af">Blue &mdash; Too Low</div><div style="font-size:12px;color:var(--muted);margin-top:3px">&lt; 15 ppm. Increase BPS.</div></div>';
  h += '<div style="background:#dcfce7;border-radius:6px;padding:10px;text-align:center"><div style="font-size:20px;margin-bottom:4px">&#x1F7E2;</div><div style="font-weight:700;font-size:13px;color:#15803d">Green &mdash; Ideal</div><div style="font-size:12px;color:var(--muted);margin-top:3px">20&ndash;30 ppm. Target range.</div></div>';
  h += '<div style="background:#fef9c3;border-radius:6px;padding:10px;text-align:center"><div style="font-size:20px;margin-bottom:4px">&#x1F7E1;</div><div style="font-weight:700;font-size:13px;color:#854d0e">Yellow &mdash; Too High</div><div style="font-size:12px;color:var(--muted);margin-top:3px">&gt; 35 ppm. Reduce BPS.</div></div>';
  h += '</div>';
  h += '<p style="font-size:13px;font-weight:600;margin:0 0 6px">Timing CO2 with your lights</p>';
  h += bullets([
    'Turn CO2 on <strong>1 hour before lights on</strong> &mdash; CO2 builds to the right level before photosynthesis starts',
    'Turn CO2 off <strong>1 hour before lights off</strong> &mdash; plants stop using it at night; running it overnight just drops pH',
    'The Recommendations tab calculates a starting BPS for your tank volume and plant load',
  ]);
  h += '<p style="font-size:13px;font-weight:600;margin:12px 0 6px">CO2 maintenance checklist</p>';
  h += bullets([
    '<strong>Drop checker fluid</strong> &mdash; replace every 1&ndash;2 weeks. Reference solution absorbs CO2 from air and drifts over time.',
    '<strong>CO2 diffuser</strong> &mdash; clean monthly. Calcium deposits block the ceramic membrane. Soak in diluted white vinegar for 30 minutes.',
    '<strong>Cylinder level (pressurised)</strong> &mdash; check monthly. Unexpected CO2 loss mid-day causes pH swings that stress fish.',
  ]);
  h += warn_box('A pH drop of more than 0.3 units overnight usually means CO2 is running too high or the drop checker fluid has lost accuracy and needs replacing.');
  h += tip_box('Wait 2&ndash;4 hours after adjusting BPS before reading the drop checker again &mdash; CO2 takes time to reach a stable level in the water.');
  h += '</div>';

  // ── GH/KH Water Hardness bonus card ──
  h += '<div class="card" style="margin-bottom:14px">';
  h += '<div style="font-size:15px;font-weight:700;margin-bottom:10px">&#x1F4A7; Water Hardness &mdash; GH and KH <span style="background:#1a6b8a;color:#fff;border-radius:4px;font-size:11px;padding:2px 7px;font-weight:600;margin-left:6px;vertical-align:middle">Freshwater</span></div>';
  h += '<p style="font-size:13px;margin:0 0 10px"><strong>GH (General Hardness)</strong> measures dissolved calcium and magnesium &mdash; it reflects how &ldquo;hard&rdquo; or &ldquo;soft&rdquo; the water is. <strong>KH (Carbonate Hardness)</strong> measures bicarbonate ions and buffers the water against pH swings. Indian municipal tap water is typically hard (GH 10&ndash;20 dGH, KH 8&ndash;15 dKH), which suits livebearers and cichlids perfectly but is too hard for soft-water fish like Discus or Cardinal Tetras.</p>';
  h += '<div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;margin-bottom:12px">';
  h += '<div style="background:#e0f2fe;border-radius:6px;padding:10px"><div style="font-weight:700;font-size:13px;color:#0369a1">Soft Water</div><div style="font-size:12px;color:var(--muted);margin-top:3px">GH 1&ndash;8 dGH<br>Tetras, Discus, Bettas, Apistogramma</div></div>';
  h += '<div style="background:#ecfdf5;border-radius:6px;padding:10px"><div style="font-weight:700;font-size:13px;color:#065f46">Medium Hard</div><div style="font-size:12px;color:var(--muted);margin-top:3px">GH 8&ndash;15 dGH<br>Community fish, Corydoras, Rainbowfish</div></div>';
  h += '<div style="background:#fef9c3;border-radius:6px;padding:10px"><div style="font-weight:700;font-size:13px;color:#854d0e">Hard Water</div><div style="font-size:12px;color:var(--muted);margin-top:3px">GH 15+ dGH<br>African Cichlids, Livebearers, Goldfish</div></div>';
  h += '</div>';
  h += '<p style="font-size:13px;font-weight:600;margin:0 0 6px">How to adjust water hardness</p>';
  h += bullets([
    'To <strong>soften</strong> hard tap water: blend with RO or distilled water. A 50/50 blend roughly halves GH. Remineralise with Seachem Equilibrium or similar to hit your fish target range.',
    'To <strong>raise GH</strong>: add crushed coral or limestone substrate. These dissolve slowly and buffer GH and KH at the same time.',
    'To <strong>lower KH</strong>: use RO water or peat filtration. Peat releases tannins that gently acidify and soften the water.',
    'Indian tap water is usually GH 10&ndash;20 dGH. Test yours once and choose fish that suit it &mdash; livebearers (Mollies, Platies, Guppies) and African Cichlids thrive in hard water without any adjustment.',
  ]);
  h += warn_box('Never use pure distilled or RO water directly &mdash; zero-mineral water causes osmotic stress. Always remineralise before adding it to the tank.');
  h += tip_box('Log GH and KH in the Water Log tab along with your other parameters. The app tracks trends and flags when levels drift outside your species target range.');
  h += '</div>';
  } // end freshwater

  // ── PART 2 header ──
  h += '<div style="background:linear-gradient(135deg,#1a5c3a,#3ab87a);color:#fff;border-radius:10px;padding:20px 22px;margin:24px 0 18px">' +
       '<div style="font-size:18px;font-weight:700;margin-bottom:4px">Part 2 &mdash; Using AquaTracker</div>' +
       '<div style="font-size:13px;opacity:.85">How each feature in this app supports your hobby, from day one through long-term care.</div>' +
       '</div>';

  function app_step(num, color, icon, title, body) {
    return '<div style="display:flex;gap:12px;margin-bottom:16px;padding-bottom:16px;border-bottom:1px solid #f0f0f0">' +
           '<div style="background:' + color + ';color:#fff;border-radius:8px;width:36px;height:36px;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:14px;flex-shrink:0">' + num + '</div>' +
           '<div style="flex:1"><div style="font-size:14px;font-weight:700;margin-bottom:6px">' + icon + ' ' + title + '</div>' + body + '</div></div>';
  }

  h += '<div class="card">';

  h += app_step(1, '#1a6b8a', '&#x1F4E6;', 'Add Your Tank',
    '<p style="font-size:13px;margin:0 0 6px">Everything in the app is tied to a tank. Click <strong>+ Add Tank</strong> in the top nav bar to create your first one.</p>' +
    bullets([
      'Enter the tank name, volume (gallons or litres), and setup date',
      'The setup date starts the <strong>New Tank Setup Checklist</strong> on the Dashboard',
      'You can have multiple tanks — switch between them using the dropdown in the nav bar',
    ])
  );

  h += app_step(2, '#4db8d4', '&#x1F527;', 'Equipment &amp; Life Tab',
    '<p style="font-size:13px;margin:0 0 6px">This is where you record everything in and around the tank.</p>' +
    bullets([
      '<strong>Equipment:</strong> log your filter, heater, light, CO2 system. The app uses filter type to adjust bioload capacity, and heater presence to check if your fish need one.',
      '<strong>Plants:</strong> choose from 20 common species. The app tracks light and CO2 requirements and uses your plant list to filter fish and plant suggestions in Recommendations.',
      '<strong>Fertilizers:</strong> pick a preset (Seachem Flourish, Easy Green, APT Zero, etc.) and the app calculates the exact dose for your tank volume. Each fertilizer creates a scheduled task in your Maintenance tab. For auto-dosers, enable <strong>Automated dosing</strong> to record your reservoir mix (concentrate + RO water), daily dose rate, and timer — the app tracks remaining volume, warns at 10%, and creates a refill task whose due date is driven by what is actually left in the reservoir. Use the <strong>Reservoir Calculator</strong> (Calculator button in the fertilizer section) to find the right concentrate-to-water ratio for any target volume.',
      '<strong>Livestock:</strong> add each species individually. The app checks bioload, tank size, and compatibility with every other species in the tank. Tap <strong>Log Feeding</strong> next to any fish to record a feeding event &mdash; the app tracks frequency so you can spot missed days. If a species is not in the built-in database, use <strong>Add custom species</strong> in the Recommendations tab to define its parameters manually.',
    ])
  );

  h += app_step(3, '#e8a838', '&#x1F9EA;', 'Water Log Tab',
    '<p style="font-size:13px;margin:0 0 6px">Log water test results here every time you test. Date, temperature, NH3, NO2, NO3, pH, and GH.</p>' +
    bullets([
      'The app draws a line chart so you can see parameter trends over time',
      'The Dashboard shows your latest readings with colour-coded status (green = safe, amber = watch, red = act now)',
      'During the nitrogen cycle, log every 2 days — the Cycle Tracker on the Dashboard reads directly from these entries',
      'If you have a CO2 system, tick <strong>CO2 was running when this sample was taken</strong> at the top of the form — the app uses this flag to give CO2-aware pH and buffering recommendations instead of generic ones',
      'Log both KH and pH together and the app will infer your dissolved CO2 concentration automatically (shown in the What To Do section on the Dashboard)',
      'All data is synced to the cloud when you are signed in — export a local backup from the nav bar as an extra precaution',
    ])
  );

  h += app_step(4, '#4db8d4', '&#x1F4CA;', 'Dashboard',
    '<p style="font-size:13px;margin:0 0 6px">Your daily snapshot. Check this every time you sit down at the tank.</p>' +
    bullets([
      '<strong>Nitrogen Cycle Tracker:</strong> shows the current cycle phase, testing frequency, and what to do next. Disappears once the cycle is complete.',
      '<strong>New Tank Setup Checklist:</strong> tracks your first-time setup steps. Auto-checks filter, heater, and water tests when you add them in other tabs.',
      '<strong>Water readings card:</strong> last logged values with status indicators. Ammonia and nitrite show a warning at any level above 0.',
      '<strong>What To Do section:</strong> personalised action items based on your latest water reading — includes fish-specific pH guidance, dissolved CO2 inferred from KH and pH, KH buffering advice, and CO2-aware recommendations when you log with the CO2 checkbox ticked.',
      '<strong>Bioload gauge:</strong> shows what percentage of your tank capacity is used by your current stocking.',
      '<strong>Upcoming tasks:</strong> next three maintenance tasks with days remaining.',
    ])
  );

  h += app_step(5, '#6b7280', '&#x1F4CB;', 'Maintenance Tab',
    '<p style="font-size:13px;margin:0 0 6px">Your task list and activity log. Add tasks manually or import from the Recommended Schedule.</p>' +
    bullets([
      'Tasks are sorted by urgency: <span style="color:var(--danger);font-weight:600">overdue</span> → <span style="color:var(--warn);font-weight:600">due soon</span> → upcoming',
      'Click <strong>Mark Done</strong> to reset the timer — the next due date recalculates automatically',
      'Click <strong>Snooze</strong> on an overdue or due-today task to postpone the reminder by 2, 3, or 6 hours',
      '<strong>Logs are displayed as a colour-coded calendar</strong> — each day shows coloured dots by task type. Tap any day to see the full detail. Colours: blue = water change, green = fertilizer, orange = filter, teal = water test, and so on.',
      'Use <strong>+ Log Activity</strong> to add a manual log entry. For a one-off fertilizer dose from your auto-doser, select Fertilizer, pick the fert from the dropdown, and tick <strong>Deduct from reservoir</strong> — the reservoir level updates automatically.',
      'Automated fertilizer refill tasks have a due date driven by remaining reservoir volume, not a fixed interval — the date shifts whenever you log a manual dose or change the recipe.',
      '<strong>Dosing Calculator:</strong> enter a volume and pick a product (dechlorinators, salts, or any fertilizer preset) to get the exact dose',
    ])
  );

  h += app_step(6, '#1a6b8a', '&#x1F4A1;', 'Recommendations Tab',
    '<p style="font-size:13px;margin:0 0 6px">The app analyses your tank and gives you personalised suggestions.</p>' +
    bullets([
      '<strong>Recommended Schedule:</strong> water change frequency, filter clean, water test, glass wipe, gravel vac, plant trimming, fertilizer doses — all tuned to your bioload and setup. Click <em>Add Task</em> to send any recommendation to Maintenance.',
      '<strong>Equipment Check:</strong> live status for your CO2 cylinder (estimated gas remaining, days left, and working pressure if logged) and automated fertilizer reservoirs (% remaining and days until refill). Each has an <em>Edit recipe</em> link if you need to update the config.',
      '<strong>Livestock Compatibility:</strong> shows the safe temperature, pH, and GH range that all your current fish agree on. Flags any incompatible pairs.',
    ])
  );

  h += app_step(7, '#8b5cf6', '&#x1F9EC;', 'Diagnose, Advise &amp; Help',
    '<p style="font-size:13px;margin:0 0 6px">Three guided wizards are available from the <strong>+</strong> floating button at the bottom of the screen. Tap it to expand the menu.</p>' +
    bullets([
      '<strong>&#x1F9EC; Diagnose:</strong> answer questions about symptoms and the wizard identifies the most likely disease, explains the cause, and gives a step-by-step treatment plan tailored to your tank type.',
      '<strong>&#x1F4AC; What can I add?:</strong> tells you which fish, shrimp, and invertebrates are compatible with your current stocking &mdash; checks temperature, pH, GH, bioload, and behaviour.',
      '<strong>&#x26A0; Help / SOS:</strong> for urgent situations such as gasping fish, an ammonia spike, or an ich outbreak. The wizard walks you through immediate actions and suggests what to log.',
    ])
  );

  h += app_step(8, '#e8a838', '&#x1F9F0;', 'Toolkit Tab',
    '<p style="font-size:13px;margin:0 0 6px">A physical equipment reference so you know exactly what to buy and have on hand.</p>' +
    bullets([
      'Lists which test kits to use for each parameter (with tips on reading them accurately)',
      'Water change equipment checklist with a step-by-step guide',
      'Cycling supplies section visible while your tank is still cycling (fishless and fish-in options)',
      'Quick reference tips: what to never do (soap, tap water on filter media) and what always helps',
    ])
  );

  h += app_step(9, '#3ab87a', '&#x1F4BE;', 'Backup &amp; Notifications',
    '<p style="font-size:13px;margin:0 0 6px">Your data is automatically synced to the cloud when you are signed in, so it is safe across devices and browser restarts.</p>' +
    bullets([
      'Click <strong>Export</strong> in the nav bar at any time to download a local JSON backup file',
      'To restore from a backup file: click <strong>Import</strong> and select your backup',
      'Export individual logs as CSV: open the Water Log, Maintenance, or Stock section and tap <strong>Export CSV</strong> to download a spreadsheet you can open in Excel or Google Sheets.',
      'Back up before major browser updates or clearing browser storage as an extra precaution',
      'The export file is human-readable &mdash; you can open it in any text editor',
      '<strong>Push notifications:</strong> the app can send browser alerts for overdue tasks, low reservoir levels, and quarantine completion reminders. Enable them from <strong>Settings</strong> &mdash; you will be asked for notification permission the first time.',
    ]) +
    tip_box('Sign in to keep your data synced automatically. If you use the app without signing in, your data is stored only in this browser.')
  );

  h += '</div>'; // close card

  // === Glossary ===
  h += '<div class="card"><div class="ctitle" style="margin-bottom:10px">Glossary</div>' +
       '<input type="text" placeholder="Search terms..." oninput="filter_glossary(this.value)" style="width:100%;box-sizing:border-box;padding:8px 10px;border:1px solid #dde3ea;border-radius:6px;font-size:13px;margin-bottom:10px">';
  var gloss_keys = Object.keys(GLOSSARY).sort(function(a,b){ return GLOSSARY[a].term.localeCompare(GLOSSARY[b].term); });
  gloss_keys.forEach(function(key) {
    var g = GLOSSARY[key];
    h += '<div class="gloss_row" data-terms="' + esc((g.term + ' ' + g.def + ' ' + key).toLowerCase()) + '" style="padding:8px 0;border-top:1px solid #f0f4f8">' +
         '<div style="display:flex;justify-content:space-between;align-items:baseline;gap:8px">' +
         '<span style="font-weight:600;font-size:13px">' + esc(g.term) + '</span>' +
         (g.range ? '<span style="font-size:11px;background:#e8f4fb;color:var(--deep);border-radius:10px;padding:1px 8px;white-space:nowrap;flex-shrink:0">' + esc(g.range) + '</span>' : '') +
         '</div>' +
         '<div style="font-size:12px;color:var(--muted);margin-top:2px">' + esc(g.def) + '</div>' +
         '</div>';
  });
  h += '</div>';

  el.innerHTML = h;
}

// ===== TOOLKIT TAB =====
function r_tools() {
  var tid = at(), d = ld(), el = document.getElementById('p-tools');
  if (!el) return;
  var tank = d.tanks.find(function(t){ return t.id === tid; });
  if (!tank) { el.innerHTML = '<p class="emsg">Add a tank first to see toolkit guidance.</p>'; return; }
  var salt = is_salt(tid), reef = is_reef(tid);
  var cyc = cycle_status(tid);
  var is_cycling = !tank.cycled && cyc.phase < 4;
  var h = '';

  function tk_tips_html(extra) {
    var tips = [
      'Wash the test tube with sample water before performing any test.',
      'Shake the liquid reagent bottle properly before use.',
      'Hold the dropper bottle completely vertical (upside down) when adding drops &mdash; this ensures consistent drop size.',
      'Test the sample as soon as possible after collecting from the source.',
      'Store the kit at room temperature in a cool, dark place when not in use.'
    ];
    if (extra) tips.push(extra);
    var out = '<div style="background:#f0f8ff;border-radius:8px;padding:12px 14px;margin-bottom:14px">';
    out += '<div style="font-size:13px;font-weight:600;margin-bottom:8px">Before you start</div>';
    tips.forEach(function(t, i) {
      out += '<div style="display:flex;gap:8px;font-size:13px;margin-bottom:5px">' +
             '<span style="font-weight:700;color:var(--surf);flex-shrink:0">' + (i+1) + '.</span>' +
             '<span>' + t + '</span></div>';
    });
    return out + '</div>';
  }
  function tk_steps_html(steps, accent) {
    var out = '';
    steps.forEach(function(s, i) {
      out += '<div style="display:flex;gap:10px;margin-bottom:10px;font-size:13px">' +
             '<div style="flex-shrink:0;width:26px;height:26px;border-radius:50%;background:' + accent + ';color:#fff;font-size:12px;font-weight:700;display:flex;align-items:center;justify-content:center">' + (i+1) + '</div>' +
             '<div style="padding-top:4px">' + s + '</div></div>';
    });
    return out;
  }

  // === Marine Test Kit Card (shown instead of BIONIX for saltwater) ===
  if (salt) {
    h += '<div class="card">';
    h += '<div class="ctitle">Marine Test Kit Guide</div>';
    h += '<p style="font-size:13px;color:var(--muted);margin-bottom:12px">Saltwater parameters require dedicated marine test kits. Here is what to use and what to target.</p>';
    var marine_tests = [
      {icon:'&#x1F321;', name:'Salinity', brands:'Refractometer (calibrate with RODI at 0 SG)', target:'33&ndash;36 ppt / 1.025&ndash;1.026 SG', how:'Fill sample well with tank water. Read at the boundary line. Calibrate monthly with RODI water (should read 0 / 1.000).', note:reef?'Stability matters more than the exact value. Sudden swings stress corals.':''},
      {icon:'&#x1F9EA;', name:'Ammonia', brands:'API Saltwater Ammonia or Salifert', target:'0 ppm', how:'Follow brand instructions — standard colorimetric test. Swirl vigorously.', note:''},
      {icon:'&#x1F9EA;', name:'Nitrite', brands:'API Saltwater or Salifert', target:'0 ppm', how:'Standard colorimetric test. Wait full development time (5 min).', note:''},
      {icon:'&#x1F9EA;', name:'Nitrate', brands:'API Saltwater Nitrate or Red Sea', target:(reef?'0&ndash;5 ppm (reef)':'0&ndash;20 ppm (FOWLR)'), how:'Shake Reagent B vigorously for 30+ seconds before use — this is critical for accurate results.', note:reef?'High nitrate (above 10 ppm) stresses SPS corals. Weekly water changes keep it in check.':''},
      {icon:'&#x1F9EA;', name:'pH', brands:'API Saltwater or Red Sea (colorimetric)', target:'8.1&ndash;8.4', how:'Standard colorimetric test. Test at the same time each day — pH fluctuates with the light cycle.', note:''},
      {icon:'&#x1F9EA;', name:'Alkalinity (KH)', brands:'Red Sea Alk Pro or Salifert KH', target:'8&ndash;11 dKH', how:'Titration test. Add reagent drop by drop until color changes. Count drops and multiply per instructions. Red Sea gives result in dKH and meq/L.', note:reef?'The most important reef parameter. Test twice weekly and dose to maintain a stable value.':''},
      {icon:'&#x1F9EA;', name:'Calcium', brands:'Red Sea Calcium Pro or Salifert', target:'380&ndash;450 ppm', how:'EDTA titration — add reagent drop by drop, count drops, multiply. Salifert: purple → colorless. Red Sea: blue → pink.', note:''},
      {icon:'&#x1F9EA;', name:'Magnesium', brands:'Red Sea Magnesium Pro or Salifert', target:'1250&ndash;1350 ppm', how:'Two-reagent titration. Follow brand instructions carefully — Mg tests take longer than Ca.', note:'Low Mg prevents Ca and KH from staying in range, even when dosed correctly.'},
      {icon:'&#x1F4B2;', name:'Phosphate (PO4)', brands:'Hanna ULR Phosphate Checker (HI-736) or Salifert', target:(reef?'Below 0.03 ppm (reef)':'Below 0.5 ppm'), how:'Hanna: mix reagent sachet in cuvette, zero meter with blank, read result. Far more accurate than colorimetric kits at reef levels.', note:reef?'Hanna ULR is essential for reef — standard kits cannot read below 0.1 ppm accurately.':''},
    ];
    marine_tests.forEach(function(t) {
      h += '<div style="border:1px solid #dde;border-radius:8px;padding:12px;margin-bottom:10px">' +
           '<div style="display:flex;gap:8px;align-items:baseline;margin-bottom:6px">' +
           '<span style="font-size:18px">' + t.icon + '</span>' +
           '<div><strong style="font-size:14px">' + t.name + '</strong>' +
           '<span style="font-size:12px;color:var(--muted);margin-left:8px">' + t.brands + '</span></div>' +
           '<span style="margin-left:auto;font-size:12px;font-weight:700;color:var(--ok)">' + t.target + '</span>' +
           '</div>' +
           '<div style="font-size:13px;color:var(--text);margin-bottom:4px">' + t.how + '</div>' +
           (t.note ? '<div style="font-size:12px;color:var(--warn);margin-top:4px">&#x26A0; ' + t.note + '</div>' : '') +
           '</div>';
    });
    h += '</div>';

  // === Salt Test Kit Instructions (brand/test selector) ===
  var tk_brands_salt = [
    {id:'salifert',      label:'Salifert',         tests:[{id:'ammonia',label:'Ammonia'},{id:'nitrite',label:'Nitrite'},{id:'nitrate',label:'Nitrate'},{id:'ph',label:'pH'},{id:'kh',label:'Alkalinity (KH)'},{id:'calcium',label:'Calcium'},{id:'magnesium',label:'Magnesium'},{id:'phosphate',label:'Phosphate'}]},
    {id:'redsea',        label:'Red Sea',           tests:[{id:'kh',label:'Alkalinity (KH)'},{id:'calcium',label:'Calcium'},{id:'magnesium',label:'Magnesium'},{id:'nitrate',label:'Nitrate'}]},
    {id:'api_salt',      label:'API Saltwater',     tests:[{id:'ammonia',label:'Ammonia'},{id:'nitrite',label:'Nitrite'},{id:'nitrate',label:'Nitrate'},{id:'ph',label:'pH'}]},
    {id:'hanna',         label:'Hanna Instruments', tests:[{id:'phosphate_ulr',label:'Phosphate ULR (HI-736)'}]},
    {id:'refractometer', label:'Refractometer',     tests:[{id:'salinity',label:'Salinity'}]},
  ];
  h += '<div class="card">';
  h += '<div class="ctitle">Test Kit Instructions</div>';
  h += '<p style="font-size:13px;color:var(--muted);margin-bottom:12px">Select your test kit brand and the test you are performing to see step-by-step instructions and reference ranges.</p>';
  h += '<div style="display:flex;gap:12px;flex-wrap:wrap;align-items:center;margin-bottom:12px">';
  h += '<div class="fg" style="margin:0;min-width:180px">';
  h += '<label style="font-size:12px;color:var(--muted);font-weight:600;display:block;margin-bottom:4px">Brand</label>';
  h += '<select style="width:100%" onchange="set_tk_brand(this.value)">';
  h += '<option value="">-- Select brand --</option>';
  tk_brands_salt.forEach(function(b) {
    h += '<option value="' + b.id + '"' + (tk_brand === b.id ? ' selected' : '') + '>' + b.label + '</option>';
  });
  h += '</select></div>';
  var sel_brand_salt = tk_brands_salt.find(function(b){ return b.id === tk_brand; });
  if (sel_brand_salt) {
    h += '<div class="fg" style="margin:0;min-width:280px">';
    h += '<label style="font-size:12px;color:var(--muted);font-weight:600;display:block;margin-bottom:4px">Test</label>';
    h += '<select style="width:100%" onchange="set_tk_test(this.value)">';
    h += '<option value="">-- Select test --</option>';
    sel_brand_salt.tests.forEach(function(t) {
      h += '<option value="' + t.id + '"' + (tk_test === t.id ? ' selected' : '') + '>' + t.label + '</option>';
    });
    h += '</select></div>';
  }
  h += '</div>';

  if (tk_brand === 'salifert' && tk_test === 'ammonia') {
    h += tk_tips_html('');
    h += '<div style="background:#f4fff7;border-radius:8px;padding:14px;border-left:4px solid #2d8a4e;margin-bottom:14px">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:12px;color:#2d8a4e">Salifert Ammonia Procedure</div>';
    h += tk_steps_html(['Fill the test vial with <strong>1 ml</strong> of tank water.','Add <strong>4 drops of NH4-1 Reagent</strong>. Cap and mix for 30 seconds.','Add <strong>4 drops of NH4-2 Reagent</strong>. Cap and shake for <strong>10 seconds</strong>.','Wait <strong>3 minutes</strong> for colour to fully develop.','Compare to the colour card. Result is in ppm (NH3/NH4+).'], '#2d8a4e');
    h += '</div><div style="background:#fff3cd;border-radius:6px;padding:10px 12px;font-size:12px;color:#856404">Target: <strong>0 ppm</strong>. Any reading above 0 in an established tank means something is wrong.</div>';
  }
  if (tk_brand === 'salifert' && tk_test === 'nitrite') {
    h += tk_tips_html('');
    h += '<div style="background:#f4fff7;border-radius:8px;padding:14px;border-left:4px solid #2d8a4e;margin-bottom:14px">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:12px;color:#2d8a4e">Salifert Nitrite Procedure</div>';
    h += tk_steps_html(['Fill the test vial with <strong>1 ml</strong> of tank water.','Add <strong>4 drops of NO2 Reagent</strong>. Cap and shake well.','Wait <strong>1 minute</strong> for colour to develop.','Compare to the colour card. Result is in ppm.'], '#2d8a4e');
    h += '</div><div style="background:#fff3cd;border-radius:6px;padding:10px 12px;font-size:12px;color:#856404">Target: <strong>0 ppm</strong>.</div>';
  }
  if (tk_brand === 'salifert' && tk_test === 'nitrate') {
    h += tk_tips_html('');
    h += '<div style="background:#f4fff7;border-radius:8px;padding:14px;border-left:4px solid #2d8a4e;margin-bottom:14px">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:12px;color:#2d8a4e">Salifert Nitrate Procedure</div>';
    h += tk_steps_html(['Fill the test vial with <strong>1 ml</strong> of tank water.','Add <strong>4 drops of NO3-1 Reagent</strong>. Cap and shake <strong>20 times</strong>.','Add <strong>2 drops of NO3-2 Reagent</strong>. Cap and shake <strong>20 times</strong>.','Wait <strong>3 minutes</strong> for colour to develop.','Compare to the colour card. Result is in ppm.'], '#2d8a4e');
    h += '</div><div style="background:#fff3cd;border-radius:6px;padding:10px 12px;font-size:12px;color:#856404">' + (reef ? 'Reef target: <strong>0&ndash;5 ppm</strong>.' : 'FOWLR target: <strong>below 20 ppm</strong>.') + '</div>';
  }
  if (tk_brand === 'salifert' && tk_test === 'ph') {
    h += tk_tips_html('Test at the same time each day — pH fluctuates with the light cycle.');
    h += '<div style="background:#f4fff7;border-radius:8px;padding:14px;border-left:4px solid #2d8a4e;margin-bottom:14px">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:12px;color:#2d8a4e">Salifert pH Procedure</div>';
    h += tk_steps_html(['Fill the test vial with <strong>2 ml</strong> of tank water.','Add <strong>4 drops of pH Reagent</strong>. Cap and shake for 5 seconds.','Compare to the colour card in natural light. Result is pH value.'], '#2d8a4e');
    h += '</div><div style="background:#fff3cd;border-radius:6px;padding:10px 12px;font-size:12px;color:#856404">Target: <strong>8.1&ndash;8.4</strong>.</div>';
  }
  if (tk_brand === 'salifert' && tk_test === 'kh') {
    h += tk_tips_html('');
    h += '<div style="background:#f4fff7;border-radius:8px;padding:14px;border-left:4px solid #2d8a4e;margin-bottom:14px">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:12px;color:#2d8a4e">Salifert Alkalinity (KH) Procedure</div>';
    h += tk_steps_html(['Fill the test vial with <strong>1 ml</strong> of tank water.','Add Alk Reagent <strong>one drop at a time</strong>, shaking and counting each drop.','Stop adding when the colour changes from <strong>blue to pink or red</strong>.','Count the total drops used.','Calculate: drops &times; 0.1 = meq/L &nbsp;|&nbsp; drops &times; 0.28 = dKH.'], '#2d8a4e');
    h += '</div><div style="background:#fff3cd;border-radius:6px;padding:10px 12px;font-size:12px;color:#856404">Target: <strong>8&ndash;11 dKH</strong>. The most critical reef parameter — keep it stable above all else.</div>';
  }
  if (tk_brand === 'salifert' && tk_test === 'calcium') {
    h += tk_tips_html('');
    h += '<div style="background:#f4fff7;border-radius:8px;padding:14px;border-left:4px solid #2d8a4e;margin-bottom:14px">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:12px;color:#2d8a4e">Salifert Calcium Procedure</div>';
    h += tk_steps_html(['Fill the test vial with <strong>1 ml</strong> of tank water.','Add <strong>1 drop of CA-1 Reagent</strong>. The solution turns blue or purple.','Add <strong>CA-2 Reagent one drop at a time</strong>, shaking after each drop.','Stop when the colour changes from <strong>blue/purple to pink</strong>.','Count drops. Each drop equals approximately <strong>25 ppm</strong> (check kit instructions for exact factor).'], '#2d8a4e');
    h += '</div><div style="background:#fff3cd;border-radius:6px;padding:10px 12px;font-size:12px;color:#856404">Target: <strong>380&ndash;450 ppm</strong>.</div>';
  }
  if (tk_brand === 'salifert' && tk_test === 'magnesium') {
    h += tk_tips_html('');
    h += '<div style="background:#f4fff7;border-radius:8px;padding:14px;border-left:4px solid #2d8a4e;margin-bottom:14px">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:12px;color:#2d8a4e">Salifert Magnesium Procedure</div>';
    h += tk_steps_html(['Fill the test vial with <strong>1 ml</strong> of tank water.','Add <strong>MG-1 Reagent</strong> as instructed. The solution turns orange or red.','Add <strong>MG-2 Reagent one drop at a time</strong>, shaking after each drop.','Stop when the colour changes from <strong>orange/red to blue</strong>.','Count drops and multiply by the factor in the kit instructions (typically 15 or 30 ppm per drop).'], '#2d8a4e');
    h += '</div><div style="background:#fff3cd;border-radius:6px;padding:10px 12px;font-size:12px;color:#856404">Target: <strong>1250&ndash;1350 ppm</strong>. Low Mg prevents Ca and KH from staying in range even when dosed.</div>';
  }
  if (tk_brand === 'salifert' && tk_test === 'phosphate') {
    h += tk_tips_html('');
    h += '<div style="background:#f4fff7;border-radius:8px;padding:14px;border-left:4px solid #2d8a4e;margin-bottom:14px">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:12px;color:#2d8a4e">Salifert Phosphate Procedure</div>';
    h += tk_steps_html(['Mix <strong>2 ml tank water</strong> and <strong>2 ml DI/RO water</strong> in the test vial.','Add <strong>4 drops of PO4-1 Reagent</strong>. Mix well.','Add <strong>1 drop of PO4-2 Reagent</strong>. Mix and wait <strong>3 minutes</strong>.','Compare to the colour card. Result is in ppm.'], '#2d8a4e');
    h += '</div><div style="background:#fff3cd;border-radius:6px;padding:10px 12px;font-size:12px;color:#856404">' + (reef ? 'Reef target: <strong>below 0.03 ppm</strong>. For reef accuracy use Hanna ULR — standard kits cannot read below 0.1 ppm reliably.' : 'Target: <strong>below 0.5 ppm</strong>.') + '</div>';
  }

  if (tk_brand === 'redsea' && tk_test === 'kh') {
    h += tk_tips_html('');
    h += '<div style="background:#fff8f8;border-radius:8px;padding:14px;border-left:4px solid #c0392b;margin-bottom:14px">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:12px;color:#c0392b">Red Sea Alkalinity (KH) Procedure</div>';
    h += tk_steps_html(['Fill the syringe with <strong>1 ml</strong> of tank water and add it to the reaction vial.','Add Reagent <strong>one drop at a time</strong>, swirling gently after each drop.','Stop when the colour changes from <strong>blue to yellow or green</strong>.','Count drops used. Calculate: drops &times; 0.36 = dKH.'], '#c0392b');
    h += '</div><div style="background:#fff3cd;border-radius:6px;padding:10px 12px;font-size:12px;color:#856404">Target: <strong>8&ndash;11 dKH</strong>. Red Sea Pro kit resolves to 0.5 dKH per drop.</div>';
  }
  if (tk_brand === 'redsea' && tk_test === 'calcium') {
    h += tk_tips_html('');
    h += '<div style="background:#fff8f8;border-radius:8px;padding:14px;border-left:4px solid #c0392b;margin-bottom:14px">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:12px;color:#c0392b">Red Sea Calcium Procedure</div>';
    h += tk_steps_html(['Fill the syringe with <strong>1 ml</strong> of tank water and add it to the reaction vial.','Add <strong>Reagent 1</strong>. The solution turns purple.','Add <strong>Reagent 2 one drop at a time</strong>, swirling after each drop.','Stop when the colour changes from <strong>purple to blue</strong>.','Count drops. Each drop equals <strong>20 ppm</strong> (Red Sea Pro kit).'], '#c0392b');
    h += '</div><div style="background:#fff3cd;border-radius:6px;padding:10px 12px;font-size:12px;color:#856404">Target: <strong>380&ndash;450 ppm</strong>.</div>';
  }
  if (tk_brand === 'redsea' && tk_test === 'magnesium') {
    h += tk_tips_html('');
    h += '<div style="background:#fff8f8;border-radius:8px;padding:14px;border-left:4px solid #c0392b;margin-bottom:14px">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:12px;color:#c0392b">Red Sea Magnesium Procedure</div>';
    h += tk_steps_html(['Mix <strong>1 ml tank water</strong> and <strong>10 ml DI/RO water</strong> in the reaction vial.','Add <strong>Reagent 1</strong>. The solution turns orange.','Add <strong>Reagent 2 one drop at a time</strong>, swirling after each drop.','Stop when the colour changes from <strong>orange to blue</strong>.','Count drops and multiply by <strong>15</strong> to get ppm.'], '#c0392b');
    h += '</div><div style="background:#fff3cd;border-radius:6px;padding:10px 12px;font-size:12px;color:#856404">Target: <strong>1250&ndash;1350 ppm</strong>.</div>';
  }
  if (tk_brand === 'redsea' && tk_test === 'nitrate') {
    h += tk_tips_html('Shake Reagent B vigorously for at least 30 seconds before adding drops.');
    h += '<div style="background:#fff8f8;border-radius:8px;padding:14px;border-left:4px solid #c0392b;margin-bottom:14px">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:12px;color:#c0392b">Red Sea Nitrate Procedure</div>';
    h += tk_steps_html(['Fill the test vial with <strong>5 ml</strong> of tank water.','Add <strong>Reagent A</strong> as indicated. Cap and mix.','Shake <strong>Reagent B for 30 seconds</strong>, then add as indicated. Cap and shake well.','Wait the full development time per kit instructions.','Compare to the colour card. Result is in ppm.'], '#c0392b');
    h += '</div><div style="background:#fff3cd;border-radius:6px;padding:10px 12px;font-size:12px;color:#856404">' + (reef ? 'Reef target: <strong>0&ndash;5 ppm</strong>.' : 'FOWLR target: <strong>below 20 ppm</strong>.') + '</div>';
  }

  if (tk_brand === 'api_salt' && tk_test === 'ammonia') {
    h += tk_tips_html('Shake Bottle 2 vigorously for at least 30 seconds before use.');
    h += '<div style="background:#f0f4ff;border-radius:8px;padding:14px;border-left:4px solid #1a73e8;margin-bottom:14px">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:12px;color:#1a73e8">API Saltwater Ammonia Procedure</div>';
    h += tk_steps_html(['Fill the test tube with <strong>5 ml</strong> of tank water.','Add <strong>8 drops from Bottle 1</strong>. Cap and mix.','Add <strong>8 drops from Bottle 2</strong>. Cap and mix for 5 seconds.','Wait <strong>5 minutes</strong> for colour to develop.','Compare colour to the card in direct natural light. Result is in ppm.'], '#1a73e8');
    h += '</div><div style="background:#fff3cd;border-radius:6px;padding:10px 12px;font-size:12px;color:#856404">Target: <strong>0 ppm</strong>.</div>';
  }
  if (tk_brand === 'api_salt' && tk_test === 'nitrite') {
    h += tk_tips_html('');
    h += '<div style="background:#f0f4ff;border-radius:8px;padding:14px;border-left:4px solid #1a73e8;margin-bottom:14px">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:12px;color:#1a73e8">API Saltwater Nitrite Procedure</div>';
    h += tk_steps_html(['Fill the test tube with <strong>5 ml</strong> of tank water.','Add <strong>5 drops of Reagent</strong>. Cap and shake for 5 seconds.','Wait <strong>5 minutes</strong> for colour to develop.','Compare colour to the card. Result is in ppm.'], '#1a73e8');
    h += '</div><div style="background:#fff3cd;border-radius:6px;padding:10px 12px;font-size:12px;color:#856404">Target: <strong>0 ppm</strong>.</div>';
  }
  if (tk_brand === 'api_salt' && tk_test === 'nitrate') {
    h += tk_tips_html('Shake Bottle 2 vigorously for at least 30 seconds — skipping this gives falsely low readings.');
    h += '<div style="background:#f0f4ff;border-radius:8px;padding:14px;border-left:4px solid #1a73e8;margin-bottom:14px">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:12px;color:#1a73e8">API Saltwater Nitrate Procedure</div>';
    h += tk_steps_html(['Fill the test tube with <strong>5 ml</strong> of tank water.','Add <strong>10 drops from Bottle 1</strong>. Cap and mix for 5 seconds.','<strong>Shake Bottle 2 vigorously for 30 seconds</strong>, then add <strong>10 drops</strong>. Cap and shake for 15 seconds.','Wait <strong>5 minutes</strong> for colour to develop.','Compare colour to the card. Result is in ppm.'], '#1a73e8');
    h += '</div><div style="background:#fff3cd;border-radius:6px;padding:10px 12px;font-size:12px;color:#856404">' + (reef ? 'Reef target: <strong>0&ndash;5 ppm</strong>.' : 'FOWLR target: <strong>below 20 ppm</strong>.') + '</div>';
  }
  if (tk_brand === 'api_salt' && tk_test === 'ph') {
    h += tk_tips_html('Test at the same time each day — pH fluctuates with the light cycle.');
    h += '<div style="background:#f0f4ff;border-radius:8px;padding:14px;border-left:4px solid #1a73e8;margin-bottom:14px">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:12px;color:#1a73e8">API Saltwater pH Procedure</div>';
    h += tk_steps_html(['Fill the test tube with <strong>5 ml</strong> of tank water.','Add <strong>3 drops of pH Reagent</strong>. Cap and mix.','Compare colour to the card in natural light. Result is pH value.'], '#1a73e8');
    h += '</div><div style="background:#fff3cd;border-radius:6px;padding:10px 12px;font-size:12px;color:#856404">Target: <strong>8.1&ndash;8.4</strong>.</div>';
  }

  if (tk_brand === 'hanna' && tk_test === 'phosphate_ulr') {
    h += '<div style="background:#fff8f0;border-radius:8px;padding:14px;border-left:4px solid #e67e22;margin-bottom:14px">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:12px;color:#e67e22">Hanna ULR Phosphate (HI-736) Procedure</div>';
    h += tk_steps_html(['Turn on the meter. Fill the cuvette with <strong>10 ml of DI/RO water</strong> for the blank. Insert and press <strong>ZERO</strong> until the display shows "0.000 ppb".','Remove the cuvette. Discard the blank water. <strong>Do not wipe or dry the inside.</strong>','Add <strong>10 ml of tank water</strong> to the cuvette. Add <strong>one HI-736A reagent sachet</strong>. Swirl gently for <strong>2 minutes</strong>.','Wait <strong>10 minutes</strong> reaction time (do not skip — reaction is time-sensitive).','Insert cuvette, press <strong>READ</strong>. Result is in ppb (micrograms per litre).','Convert: divide by 1000 to get ppm. e.g. 20 ppb = 0.020 ppm.'], '#e67e22');
    h += '</div><div style="background:#fff3cd;border-radius:6px;padding:10px 12px;font-size:12px;color:#856404">Reef target: <strong>below 30 ppb (0.03 ppm)</strong>. Standard colorimetric kits cannot read accurately below 0.1 ppm.</div>';
  }

  if (tk_brand === 'refractometer' && tk_test === 'salinity') {
    h += '<div style="background:#f8f0ff;border-radius:8px;padding:14px;border-left:4px solid #8e44ad;margin-bottom:14px">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:12px;color:#8e44ad">Refractometer Salinity Procedure</div>';
    h += tk_steps_html(['<strong>Calibrate first:</strong> add 1&ndash;2 drops of <strong>RO/DI water</strong> to the prism, close the daylight plate, and look through the eyepiece. Adjust the calibration screw until the boundary reads <strong>0 ppt / 1.000 SG</strong>. Wipe the prism clean.','Add <strong>1&ndash;2 drops of tank water</strong> to the prism. Close the daylight plate and wait 30 seconds.','Look through the eyepiece and read the value at the boundary between blue and white. Left scale = <strong>ppt</strong>. Right scale = <strong>SG</strong>.'], '#8e44ad');
    h += '</div><div style="background:#fff3cd;border-radius:6px;padding:10px 12px;font-size:12px;color:#856404">Target: <strong>33&ndash;36 ppt / 1.025&ndash;1.026 SG</strong>. Calibrate monthly with RO/DI water only. Temperature affects SG readings — calibrate at room temperature.</div>';
  }

  h += '</div>';
  }

  // === Test Kit Instructions (freshwater — BIONIX) ===
  if (!salt) {
  var tk_brands = [
    {id:'bionix', label:'BIONIX', tests:[
      {id:'ph',       label:'pH'},
      {id:'ammonia',  label:'Ammonia'},
      {id:'nitrite',  label:'Nitrite'},
      {id:'nitrate',  label:'Nitrate'},
      {id:'th_ca_mg',      label:'Total Hardness, Calcium & Magnesium'},
      {id:'kh_alkalinity', label:'Carbonate Hardness (KH) / Alkalinity'}
    ]}
  ];
  h += '<div class="card">';
  h += '<div class="ctitle">Test Kit Instructions</div>';
  h += '<p style="font-size:13px;color:var(--muted);margin-bottom:12px">Select your test kit brand and the test you are performing to see step-by-step instructions and a result calculator.</p>';
  // Brand selector
  h += '<div style="display:flex;gap:12px;flex-wrap:wrap;align-items:center;margin-bottom:12px">';
  h += '<div class="fg" style="margin:0;min-width:180px">';
  h += '<label style="font-size:12px;color:var(--muted);font-weight:600;display:block;margin-bottom:4px">Brand</label>';
  h += '<select style="width:100%" onchange="set_tk_brand(this.value)">';
  h += '<option value="">-- Select brand --</option>';
  tk_brands.forEach(function(b) {
    h += '<option value="' + b.id + '"' + (tk_brand === b.id ? ' selected' : '') + '>' + b.label + '</option>';
  });
  h += '</select></div>';
  // Test selector
  var sel_brand = tk_brands.find(function(b){ return b.id === tk_brand; });
  if (sel_brand) {
    h += '<div class="fg" style="margin:0;min-width:280px">';
    h += '<label style="font-size:12px;color:var(--muted);font-weight:600;display:block;margin-bottom:4px">Test</label>';
    h += '<select style="width:100%" onchange="set_tk_test(this.value)">';
    h += '<option value="">-- Select test --</option>';
    sel_brand.tests.forEach(function(t) {
      h += '<option value="' + t.id + '"' + (tk_test === t.id ? ' selected' : '') + '>' + t.label + '</option>';
    });
    h += '</select></div>';
  }
  h += '</div>';

  // BIONIX — pH
  if (tk_brand === 'bionix' && tk_test === 'ph') {
    h += tk_tips_html('While matching the colour, always place the test tube against a white background for maximum accuracy.');
    h += '<div style="background:#f8fbff;border-radius:8px;padding:14px;border-left:4px solid #4db8d4;margin-bottom:14px">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:12px;color:#1a6b8a">pH Test Procedure</div>';
    h += tk_steps_html([
      'Fill the test tube with <strong>2.5 ml</strong> of sample water using the syringe.',
      'Add <strong>3 drops of pH Reagent 1</strong>. Hold the dropper bottle upside down and completely vertical.',
      'Cap the tube and shake vigorously for <strong>5 seconds</strong>.',
      'Compare the colour with the <strong>colour card</strong>, holding the tube against the white background of the card. The closest match is your pH reading.'
    ], '#4db8d4');
    h += '</div>';
    h += '<div style="background:#f5f0ff;border-radius:8px;padding:10px 14px;margin-bottom:14px;font-size:13px">';
    h += '<div style="font-weight:600;margin-bottom:8px">Typical freshwater pH reference</div>';
    h += '<div class="tw"><table style="font-size:12px"><tr><th>pH</th><th>Meaning</th><th>Common for</th></tr>';
    [
      ['6.0 &ndash; 6.5', 'Soft, acidic',    'Discus, cardinal tetra, soft-water plants'],
      ['6.5 &ndash; 7.0', 'Slightly acidic', 'Most community fish, neon tetra, corydoras'],
      ['7.0',             'Neutral',          'General community tanks'],
      ['7.0 &ndash; 7.5', 'Slightly basic',  'Guppies, platies, mollies'],
      ['7.5 &ndash; 8.5', 'Hard, alkaline',  'African cichlids, livebearers'],
    ].forEach(function(r) {
      h += '<tr><td><strong>' + r[0] + '</strong></td><td>' + r[1] + '</td><td style="color:var(--muted)">' + r[2] + '</td></tr>';
    });
    h += '</table></div></div>';
    h += '<div style="background:#fff3cd;border-radius:6px;padding:10px 12px;font-size:12px;color:#856404">' +
         '<strong>Tip:</strong> pH stability matters more than the exact number. A sudden shift of 0.5 or more in a day stresses fish significantly. Test at the same time each day for consistent readings.' +
         '</div>';
  }

  // BIONIX — Ammonia
  if (tk_brand === 'bionix' && tk_test === 'ammonia') {
    h += tk_tips_html(null);
    h += '<div style="background:#f8fbff;border-radius:8px;padding:14px;border-left:4px solid #e05252;margin-bottom:14px">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:12px;color:#c0392b">Ammonia Test Procedure</div>';
    h += tk_steps_html([
      'Fill the glass test tube with <strong>2.5 ml</strong> of sample water using the syringe.',
      'Add <strong>4 drops of Ammonia Reagent 1</strong> and <strong>4 drops of Ammonia Reagent 2</strong>. Hold the dropper bottle upside down and completely vertical.',
      'Cap the tube and shake vigorously for a few seconds.',
      'Add <strong>4 drops of Ammonia Reagent 3</strong>. Cap and shake vigorously for <strong>15 seconds</strong>.',
      'Wait <strong>15&ndash;20 minutes</strong> for the colour to fully develop.',
      'Compare the colour with the colour card, holding the tube against the white background. The closest match is your Total Ammonia Nitrogen (TAN) in ppm.'
    ], '#e05252');
    h += '</div>';
    h += '<div style="background:#fff3cd;border-radius:8px;padding:12px 14px;margin-bottom:14px;font-size:13px">';
    h += '<div style="font-weight:600;margin-bottom:6px">&#x26A0; Un-ionized Ammonia (UIA) — the toxic fraction</div>';
    h += '<p style="margin:0 0 6px">The test measures <strong>Total Ammonia Nitrogen (TAN)</strong>. Un-ionized ammonia (UIA) is ~100&times; more toxic than ionized ammonia and is harmful from as low as <strong>0.05 mg/L</strong>.</p>';
    h += '<p style="margin:0">To find UIA: multiply TAN by the factor from the table below (using your water temperature and pH).</p>';
    h += '</div>';
    // UIA fraction table (simplified common values)
    h += '<div style="background:#f8fbff;border-radius:8px;padding:12px 14px;font-size:12px">';
    h += '<div style="font-weight:600;margin-bottom:8px;font-size:13px">UIA fraction table &mdash; multiply TAN by this factor</div>';
    h += '<div class="tw"><table style="font-size:12px"><tr><th>pH \\ Temp</th><th>20&deg;C / 68&deg;F</th><th>24&deg;C / 75&deg;F</th><th>28&deg;C / 82&deg;F</th><th>30&deg;C / 86&deg;F</th></tr>';
    [
      ['6.5', '0.0010', '0.0015', '0.0022', '0.0027'],
      ['7.0', '0.0032', '0.0047', '0.0069', '0.0085'],
      ['7.5', '0.0100', '0.0148', '0.0216', '0.0266'],
      ['8.0', '0.0312', '0.0454', '0.0654', '0.0799'],
      ['8.5', '0.0918', '0.1307', '0.1824', '0.2175'],
    ].forEach(function(r) {
      h += '<tr><td><strong>' + r[0] + '</strong></td><td>' + r[1] + '</td><td>' + r[2] + '</td><td>' + r[3] + '</td><td>' + r[4] + '</td></tr>';
    });
    h += '</table></div>';
    h += '<p style="margin:8px 0 0;color:var(--muted)">Example: TAN = 0.5 ppm, pH 7.5, 24&deg;C &rarr; UIA = 0.5 &times; 0.0148 = <strong>0.0074 ppm</strong>. Threshold for harm: 0.05 ppm.</p>';
    h += '</div>';
  }

  // BIONIX — Nitrite
  if (tk_brand === 'bionix' && tk_test === 'nitrite') {
    h += tk_tips_html(null);
    h += '<div style="background:#f8fbff;border-radius:8px;padding:14px;border-left:4px solid #e8a838;margin-bottom:14px">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:12px;color:#b7791f">Nitrite Test Procedure</div>';
    h += tk_steps_html([
      'Fill the test tube with <strong>2 ml</strong> of sample water using the syringe.',
      'Add <strong>2 drops of Nitrite &amp; Nitrate Reagent 1</strong>. Hold the dropper bottle upside down and completely vertical.',
      'Cap and shake properly for <strong>10 seconds</strong>.',
      'Add <strong>2 drops of Nitrite &amp; Nitrate Reagent 2</strong>. Cap and shake slowly for <strong>5 seconds</strong>.',
      'Wait <strong>5 minutes</strong>, then compare the colour with the colour card against a white background.'
    ], '#e8a838');
    h += '</div>';
    h += '<div style="background:#fff3cd;border-radius:6px;padding:10px 12px;font-size:12px;color:#856404">' +
         '<strong>Note:</strong> In some cases no colour develops if nitrite is zero &mdash; a clear result is a good result.' +
         '</div>';
  }

  // BIONIX — Nitrate
  if (tk_brand === 'bionix' && tk_test === 'nitrate') {
    h += tk_tips_html(null);
    h += '<div style="background:#f8fbff;border-radius:8px;padding:14px;border-left:4px solid #3ab87a;margin-bottom:14px">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:12px;color:#1e7a4a">Nitrate Test Procedure</div>';
    h += tk_steps_html([
      'Fill the test tube with <strong>2 ml</strong> of sample water using the syringe.',
      'Add less than <strong>&frac14; of the micro spoon</strong> of Nitrite &amp; Nitrate Reagent 3. Do not overfill the spoon.',
      'Shake the solution vigorously for <strong>1 minute</strong>.',
      'Add <strong>3 drops of Nitrite &amp; Nitrate Reagent 1</strong>. Cap and shake well for 5 seconds, then let the tube stand still for 10 seconds.',
      'Add <strong>3 drops of Nitrite &amp; Nitrate Reagent 2</strong>. Cap and shake well for <strong>5 seconds</strong>.',
      'Wait <strong>5 minutes</strong> for the colour to fully develop, then compare with the colour card against a white background.'
    ], '#3ab87a');
    h += '</div>';
    h += '<div style="background:#fff3cd;border-radius:6px;padding:10px 12px;font-size:12px;color:#856404">' +
         '<strong>Note:</strong> In some cases no colour develops if nitrate is zero &mdash; a clear result is a good result.' +
         '</div>';
  }

  // BIONIX — Total Hardness, Calcium & Magnesium
  if (tk_brand === 'bionix' && tk_test === 'th_ca_mg') {
    h += tk_tips_html(null);

    // Two-column layout: Total Hardness | Calcium
    h += '<div style="display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-bottom:14px">';

    // Total Hardness procedure
    h += '<div style="background:#f8fbff;border-radius:8px;padding:12px 14px;border-left:4px solid #4db8d4">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:10px;color:#1a6b8a">Total Hardness Procedure</div>';
    [
      ['Reagent 1', 'Take <strong>2 ml</strong> of sample water. Add <strong>2 drops of Reagent 1</strong> and shake for a few seconds.'],
      ['Reagent 2', 'Add <strong>Reagent 2</strong> (not more than &frac14; of the small plastic spoon). Shake to mix. Colour will turn <em>wine red, pink, or purple</em> (purple = low hardness).'],
      ['Reagent 3', 'Add <strong>Reagent 3 drop by drop</strong>, shaking gently and waiting 1 second after each drop. Continue until the colour changes to <strong>light blue</strong>. Count all drops used.'],
    ].forEach(function(s, i) {
      h += '<div style="display:flex;gap:8px;margin-bottom:8px;font-size:13px">' +
           '<div style="flex-shrink:0;width:24px;height:24px;border-radius:50%;background:var(--surf);color:#fff;font-size:11px;font-weight:700;display:flex;align-items:center;justify-content:center">' + (i+1) + '</div>' +
           '<div><span style="font-size:11px;font-weight:700;color:#1a6b8a;display:block;margin-bottom:2px">' + s[0] + '</span>' + s[1] + '</div></div>';
    });
    h += '<div style="background:#e8f4fd;border-radius:6px;padding:8px 10px;font-size:13px;margin-top:4px">' +
         '<strong>Formula:</strong> Total Hardness (ppm) = Drops of Reagent 3 &times; 25</div>';
    h += '</div>';

    // Calcium procedure
    h += '<div style="background:#f8fbff;border-radius:8px;padding:12px 14px;border-left:4px solid #3ab87a">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:10px;color:#1e7a4a">Calcium Procedure</div>';
    [
      ['Reagent 4', 'Take a fresh <strong>2 ml</strong> of sample water. Add <strong>2 drops of Reagent 4</strong> and shake for a few seconds.'],
      ['Reagent 5', 'Add <strong>Reagent 5</strong> (not more than &frac14; of the plastic spoon). Shake to mix. Colour will turn <em>orange red or pink</em>.'],
      ['Reagent 3', 'Add <strong>Reagent 3 drop by drop</strong>, shaking and waiting 1 second after each drop. Continue until the colour changes to <strong>purple</strong>. Count all drops used.'],
    ].forEach(function(s, i) {
      h += '<div style="display:flex;gap:8px;margin-bottom:8px;font-size:13px">' +
           '<div style="flex-shrink:0;width:24px;height:24px;border-radius:50%;background:#3ab87a;color:#fff;font-size:11px;font-weight:700;display:flex;align-items:center;justify-content:center">' + (i+1) + '</div>' +
           '<div><span style="font-size:11px;font-weight:700;color:#1e7a4a;display:block;margin-bottom:2px">' + s[0] + '</span>' + s[1] + '</div></div>';
    });
    h += '<div style="background:#eaf8f1;border-radius:6px;padding:8px 10px;font-size:13px;margin-top:4px">' +
         '<strong>Formula:</strong> Calcium (ppm) = Drops of Reagent 3 &times; 10</div>';
    h += '</div>';
    h += '</div>'; // end grid

    // Derived formulas reference
    h += '<div style="background:#f5f0ff;border-radius:8px;padding:10px 14px;margin-bottom:16px;font-size:13px">';
    h += '<div style="font-weight:600;margin-bottom:6px">Derived values (calculated automatically below)</div>';
    h += '<div style="display:grid;grid-template-columns:1fr 1fr;gap:4px 20px;">';
    [
      ['Magnesium (ppm)', '6 &times; (Drops R3 for TH &minus; Drops R3 for Ca)'],
      ['Calcium Hardness (ppm)', '2.5 &times; Calcium'],
      ['Magnesium Hardness (ppm)', 'Total Hardness &minus; Calcium Hardness'],
    ].forEach(function(f) {
      h += '<div style="color:var(--muted)">' + f[0] + '</div><div>' + f[1] + '</div>';
    });
    h += '</div></div>';

    // Calculator
    h += '<div style="background:#fff;border:1px solid #e0e0e0;border-radius:8px;padding:14px">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:10px">Result Calculator</div>';
    h += '<div style="display:flex;gap:16px;flex-wrap:wrap;margin-bottom:12px">';
    h += '<div class="fg" style="margin:0">' +
         '<label style="font-size:12px;font-weight:600">Drops of Reagent 3 used in <span style="color:#1a6b8a">Total Hardness</span> test</label>' +
         '<input type="number" id="tk_drops_th" min="0" max="99" placeholder="e.g. 8" style="width:120px" oninput="calc_tk_bionix()"></div>';
    h += '<div class="fg" style="margin:0">' +
         '<label style="font-size:12px;font-weight:600">Drops of Reagent 3 used in <span style="color:#1e7a4a">Calcium</span> test</label>' +
         '<input type="number" id="tk_drops_ca" min="0" max="99" placeholder="e.g. 5" style="width:120px" oninput="calc_tk_bionix()"></div>';
    h += '</div>';
    h += '<div id="tk_results"><p style="font-size:13px;color:var(--muted)">Enter the drops above to see your results.</p></div>';
    h += '</div>';
  }

  // BIONIX — Carbonate Hardness (KH) / Alkalinity
  if (tk_brand === 'bionix' && tk_test === 'kh_alkalinity') {
    h += tk_tips_html('Note down values A and B as you go &mdash; you will need both for the final calculation.');
    h += '<div style="background:#f8fbff;border-radius:8px;padding:14px;border-left:4px solid #e07b39;margin-bottom:14px">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:12px;color:#8a4010">KH / Alkalinity Test Procedure</div>';
    h += tk_steps_html([
      'Fill the test tube with <strong>2 ml</strong> of sample water using the syringe.',
      'Add <strong>1 drop of Alkalinity Reagent 1</strong>. Close the cap and shake for a few seconds.',
      '<strong>If the solution turns pink:</strong> Add <strong>Alkalinity Reagent 2 drop by drop</strong> until the colour changes from pink to <strong>colourless</strong>. Count the drops used &mdash; this is value <strong>A</strong>. <br><span style="color:var(--muted);font-size:12px">If the colour remains unchanged after Reagent 1, then A&nbsp;=&nbsp;0.</span>',
      'Add <strong>1 drop of Alkalinity Reagent 3</strong> to the test tube. The solution will change colour to <strong>Orange</strong>.',
      'Add <strong>Alkalinity Reagent 2 drop by drop</strong>, shaking gently and waiting 1 second after each drop. Continue until the colour changes from Orange to <strong>Pinkish Red</strong>. Count all drops &mdash; this is value <strong>B</strong>.'
    ], '#e07b39');
    h += '</div>';
    h += '<div style="background:#fff8f0;border-radius:8px;padding:10px 14px;margin-bottom:14px;font-size:13px">';
    h += '<div style="font-weight:600;margin-bottom:6px">Formulas</div>';
    h += '<div style="display:grid;grid-template-columns:auto 1fr;gap:4px 16px;font-size:13px">';
    [
      ['Total Alkalinity (ppm)',          'B &times; 25'],
      ['Carbonate Alkalinity (ppm CaCO3)','2 &times; A &times; 25'],
      ['Bicarbonate Alkalinity (ppm)',    '(B &minus; 2A) &times; 25'],
      ['KH (dKH)',                        'Total Alkalinity &divide; 17.86'],
    ].forEach(function(f) {
      h += '<div style="font-weight:600;color:#8a4010;white-space:nowrap">' + f[0] + '</div><div>' + f[1] + '</div>';
    });
    h += '</div></div>';
    h += '<div style="background:#fff;border:1px solid #e0e0e0;border-radius:8px;padding:14px">';
    h += '<div style="font-size:13px;font-weight:700;margin-bottom:10px">Result Calculator</div>';
    h += '<div style="display:flex;gap:16px;flex-wrap:wrap;margin-bottom:12px">';
    h += '<div class="fg" style="margin:0"><label style="font-size:12px;font-weight:600">Value <strong>A</strong> (drops to clear pink phase, 0 if no pink)</label>' +
         '<input type="number" id="tk_kh_a" min="0" max="99" placeholder="e.g. 0" style="width:120px" oninput="calc_tk_kh()"></div>';
    h += '<div class="fg" style="margin:0"><label style="font-size:12px;font-weight:600">Value <strong>B</strong> (drops to change Orange to Pinkish Red)</label>' +
         '<input type="number" id="tk_kh_b" min="0" max="99" placeholder="e.g. 6" style="width:120px" oninput="calc_tk_kh()"></div>';
    h += '</div>';
    h += '<div id="tk_kh_results"><p style="font-size:13px;color:var(--muted)">Enter values A and B above to see your results.</p></div>';
    h += '</div>';
  }
  if (!tk_brand) {    h += '<p style="font-size:13px;color:var(--muted);padding:8px 0">Select a brand above to see instructions.</p>';
  } else if (!tk_test) {
    h += '<p style="font-size:13px;color:var(--muted);padding:8px 0">Select a test above to see the procedure.</p>';
  }

  h += '</div>'; // end Test Kit card
  } // end !salt

  // === Calculators ===
  var last_w = (d.water||[]).filter(function(x){return x.tank_id===tid;}).sort(function(a,b){return b.date.localeCompare(a.date);})[0];
  var last_gh_v = last_w && last_w.gh != null ? last_w.gh : '';
  var last_kh_v = last_w && last_w.kh != null ? last_w.kh : '';
  var wc_sub_l_t   = calc_substrate_liters(tid);
  var wc_sub_gal_t = wc_sub_l_t / 3.78541;
  var wc_eff_gal_t = Math.max((tank.gallons||0) - wc_sub_gal_t, 0);
  var wc_eff_lbl_t = get_pref().vol === 'L' ? (Math.round(wc_eff_gal_t*3.78541*10)/10)+' L' : (Math.round(wc_eff_gal_t*10)/10)+' gal';
  var dose_def_t   = Math.round(wc_eff_gal_t*(get_pref().vol==='L'?3.78541:1)*10)/10;
  var tank_vol_lbl = get_pref().vol === 'L' ? Math.round((tank.gallons||0)*3.78541) : Math.round((tank.gallons||0)*10)/10;

  h += '<div class="card"><div class="ctitle">Calculators</div>';

  // ── Water Change ──
  h += '<div style="margin-bottom:18px">';
  h += '<div style="font-size:13px;font-weight:700;color:var(--mid);text-transform:uppercase;letter-spacing:0.5px;margin-bottom:8px">Water Change</div>';
  h += '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:13px;margin-bottom:6px">';
  h += '<span>Effective volume: <strong>' + wc_eff_lbl_t + '</strong>';
  if (wc_sub_l_t > 0) h += ' <span style="font-size:11px;color:var(--muted)">(tank minus ' + wc_sub_l_t + ' L substrate)</span>';
  h += '</span></div>';
  h += '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:13px">';
  h += '<span>Change:</span><input type="number" id="wc_pct" value="25" min="1" max="100" style="width:70px" oninput="calc_wc()"><span>%</span>';
  h += '</div><div id="wc_result" style="margin-top:8px;font-size:13px"></div>';
  h += '</div>';

  // ── Dosing ──
  h += '<div style="margin-bottom:18px;padding-top:14px;border-top:1px solid #f0f0f0">';
  h += '<div style="font-size:13px;font-weight:700;color:var(--mid);text-transform:uppercase;letter-spacing:0.5px;margin-bottom:8px">Product Dose</div>';
  h += '<div style="display:flex;gap:12px;flex-wrap:wrap;align-items:flex-end;margin-bottom:10px">';
  h += '<div class="fg" style="margin:0;flex:2;min-width:160px"><label style="font-size:12px;font-weight:600;color:var(--muted);display:block;margin-bottom:4px">Product</label>';
  h += '<select id="dose_prod" style="width:100%" onchange="calc_dose()">';
  h += '<optgroup label="Water Treatment"><option value="prime">Seachem Prime</option><option value="safe">Seachem Safe (powder)</option><option value="aquasafe">Tetra AquaSafe / API StressCoat</option><option value="generic">Generic dechlorinator (5 ml / 40 L)</option><option value="aq_salt">Aquarium salt — tonic</option><option value="epsom">Epsom salt — bloat/dropsy</option></optgroup>';
  h += '<optgroup label="Fertilizers">';
  Object.keys(_fert).forEach(function(k){ if (_fert[k].ml_per_gal) h += '<option value="fert_' + k + '">' + _fert[k].name + '</option>'; });
  h += '</optgroup></select></div>';
  h += '<div class="fg" style="margin:0;min-width:110px"><label style="font-size:12px;font-weight:600;color:var(--muted);display:block;margin-bottom:4px">Volume (' + v_lbl() + ')</label>';
  h += '<input type="number" id="dose_vol" value="' + dose_def_t + '" min="0.1" step="0.1" oninput="calc_dose()" style="width:100%"></div>';
  h += '</div><div id="dose_result" style="font-size:13px"></div>';
  h += '</div>';

  // ── GH Adjustment ──
  h += '<div style="margin-bottom:18px;padding-top:14px;border-top:1px solid #f0f0f0">';
  h += '<div style="font-size:13px;font-weight:700;color:var(--mid);text-transform:uppercase;letter-spacing:0.5px;margin-bottom:8px">GH Adjustment &mdash; Seachem Equilibrium</div>';
  h += '<div style="display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end;margin-bottom:10px">';
  h += '<div class="fg" style="margin:0;min-width:100px"><label style="font-size:12px;font-weight:600;color:var(--muted);display:block;margin-bottom:4px">Current GH (dGH)</label><input type="number" id="gh_cur" value="' + last_gh_v + '" min="0" step="0.5" placeholder="e.g. 2" oninput="calc_gh()" style="width:100%"></div>';
  h += '<div class="fg" style="margin:0;min-width:100px"><label style="font-size:12px;font-weight:600;color:var(--muted);display:block;margin-bottom:4px">Target GH (dGH)</label><input type="number" id="gh_tgt" value="6" min="0" step="0.5" oninput="calc_gh()" style="width:100%"></div>';
  h += '<div class="fg" style="margin:0;min-width:110px"><label style="font-size:12px;font-weight:600;color:var(--muted);display:block;margin-bottom:4px">Tank volume (' + v_lbl() + ')</label><input type="number" id="gh_vol" value="' + tank_vol_lbl + '" min="1" step="1" oninput="calc_gh()" style="width:100%"></div>';
  h += '</div><div id="gh_result" style="font-size:13px"></div>';
  h += '</div>';

  // ── KH Adjustment ──
  h += '<div style="padding-top:14px;border-top:1px solid #f0f0f0">';
  h += '<div style="font-size:13px;font-weight:700;color:var(--mid);text-transform:uppercase;letter-spacing:0.5px;margin-bottom:8px">KH Adjustment &mdash; Baking Soda / Alkaline Buffer</div>';
  h += '<div style="display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end;margin-bottom:10px">';
  h += '<div class="fg" style="margin:0;min-width:100px"><label style="font-size:12px;font-weight:600;color:var(--muted);display:block;margin-bottom:4px">Current KH (dKH)</label><input type="number" id="kh_cur" value="' + last_kh_v + '" min="0" step="0.5" placeholder="e.g. 1" oninput="calc_kh()" style="width:100%"></div>';
  h += '<div class="fg" style="margin:0;min-width:100px"><label style="font-size:12px;font-weight:600;color:var(--muted);display:block;margin-bottom:4px">Target KH (dKH)</label><input type="number" id="kh_tgt" value="4" min="0" step="0.5" oninput="calc_kh()" style="width:100%"></div>';
  h += '<div class="fg" style="margin:0;min-width:110px"><label style="font-size:12px;font-weight:600;color:var(--muted);display:block;margin-bottom:4px">Tank volume (' + v_lbl() + ')</label><input type="number" id="kh_vol" value="' + tank_vol_lbl + '" min="1" step="1" oninput="calc_kh()" style="width:100%"></div>';
  h += '</div><div id="kh_result" style="font-size:13px"></div>';
  h += '</div>';

  h += '</div>'; // end calculators card

  // === Water Testing Tools ===
  h += '<div class="card">';
  h += '<div class="ctitle">Water Testing Tools</div>';
  h += '<p style="font-size:13px;color:var(--muted);margin-bottom:12px">Physical items needed to accurately measure each parameter you log in the app.</p>';
  h += '<div class="tw"><table><tr><th>Parameter</th><th>What You Need</th><th>Tip</th></tr>';
  [
    ['NH3 &mdash; Ammonia',   'BIONIX Test Kit', 'Compare colour card in natural daylight, not yellow or warm LED light'],
    ['NO2 &mdash; Nitrite',   'BIONIX Test Kit', 'Test every 2 days while cycling. Target 0 ppm at all times.'],
    ['NO3 &mdash; Nitrate',   'BIONIX Test Kit', 'Keep below 20 ppm. Do a water change if reading exceeds 40 ppm.'],
    ['pH',                    'BIONIX Test Kit', 'Test at the same time each day. Stability matters more than the exact number.'],
    ['GH &mdash; Hardness',   'BIONIX Test Kit', 'Count drops until colour changes. BIONIX: drops &times; 25 = ppm. Ideal 4&ndash;12 dGH (71&ndash;215 ppm).'],
    ['KH &mdash; Carbonate Hardness', 'BIONIX Test Kit', 'BIONIX: B drops &times; 25 = Total Alkalinity ppm; &divide; 17.86 = dKH. Ideal 3&ndash;8 dKH. Low KH (&lt; 2) risks pH crash.'],
    ['CO2 (injected tanks)',  'CO2 Drop Checker', 'Fill with 4 dKH reference water + bromothymol blue. Green = 20&ndash;30 ppm ideal. Blue = too little, Yellow = too much.'],
    ['Temperature',           'Digital aquarium thermometer', 'Stick-on strip thermometers are inaccurate. Use a digital probe.'],
  ].forEach(function(r) {
    h += '<tr><td><strong>' + r[0] + '</strong></td><td>' + r[1] + '</td><td style="color:var(--muted);font-size:12px">' + r[2] + '</td></tr>';
  });
  h += '</table></div>';
  h += '<div style="margin-top:10px;background:#f0f8ff;border-radius:6px;padding:10px 12px;font-size:13px">' +
       '<strong>Kit recommendation:</strong> The BIONIX Test Kit covers NH3, NO2, NO3, pH, GH, and KH in one box. ' +
       'For CO2 injection, add a drop checker with 4 dKH reference solution and bromothymol blue indicator. Both are available at aquarium stores and online.</div>';
  h += '</div>';

  // === Water Change Equipment ===
  h += '<div class="card">';
  h += '<div class="ctitle">Water Change Equipment</div>';
  h += '<div style="display:grid;grid-template-columns:1fr 1fr;gap:20px">';

  // Left: what you need
  h += '<div><div style="font-weight:600;font-size:13px;margin-bottom:10px">What you need</div>';
  [
    ['🪣', 'Gravel siphon / vacuum',      'Python No Spill, EHEIM, or any standard siphon hose'],
    ['🪣', 'Dedicated bucket',             '5&ndash;10 gal &mdash; never used with soap or cleaning products'],
    ['🧪', 'Dechlorinator',                'Seachem Prime or API Stress Coat+ &mdash; always treat tap water first'],
    ['🌡', 'Thermometer',                  'Match new water temperature to tank before adding'],
    ['🫧', 'Algae scraper (optional)',     'Wipe glass before the water change so debris gets siphoned out'],
  ].forEach(function(e) {
    h += '<div style="display:flex;align-items:flex-start;gap:8px;margin-bottom:9px">' +
         '<span style="font-size:17px;flex-shrink:0">' + e[0] + '</span>' +
         '<div><div style="font-size:13px;font-weight:500">' + e[1] + '</div>' +
         '<div style="font-size:12px;color:var(--muted)">' + e[2] + '</div></div></div>';
  });
  h += '</div>';

  // Right: step-by-step
  h += '<div><div style="font-weight:600;font-size:13px;margin-bottom:10px">Step-by-step</div>';
  [
    'Turn off the heater and filter',
    'Siphon from the substrate &mdash; vacuum gravel as you drain',
    'Remove 25&ndash;50% of the tank water into your bucket',
    'Fill a clean bucket with tap water close to tank temperature',
    'Add dechlorinator to the new water (Prime: 1 ml per 10 gal)',
    'Pour treated water slowly &mdash; avoid disturbing substrate',
    'Turn filter and heater back on',
    'Log the water change in the Maintenance tab',
  ].forEach(function(s, i) {
    h += '<div style="display:flex;gap:8px;margin-bottom:7px;font-size:13px">' +
         '<span style="font-weight:700;color:var(--surf);flex-shrink:0;min-width:18px">' + (i + 1) + '.</span>' +
         '<span>' + s + '</span></div>';
  });
  h += '</div></div></div>';

  // === Cycling Supplies (only while cycling) ===
  if (is_cycling) {
    h += '<div class="card" style="border-left:4px solid ' + cyc.color + '">';
    h += '<div class="ctitle">Cycling Supplies <span class="pill" style="background:' + cyc.color + ';color:#fff;font-size:12px">' + cyc.label + '</span></div>';
    h += '<p style="font-size:13px;color:var(--muted);margin-bottom:12px">Your tank is still cycling. Here is what to have on hand.</p>';
    h += '<div style="display:grid;grid-template-columns:1fr 1fr;gap:20px">';

    h += '<div><div style="font-weight:600;font-size:13px;margin-bottom:10px">Fishless cycle</div>';
    [
      ['🧪', 'Pure ammonia (Dr. Tim\\'s or ACE)',  'Must be clear &mdash; no surfactants, no scents, no dyes. Dose to 2&ndash;4 ppm.'],
      ['📊', 'Test kit',                          'Re-dose to 2 ppm when NH3 drops to 0. Cycle is done when NH3 and NO2 both hit 0 within 24 h of dosing.'],
    ].forEach(function(e) {
      h += '<div style="display:flex;align-items:flex-start;gap:8px;margin-bottom:9px">' +
           '<span style="font-size:17px;flex-shrink:0">' + e[0] + '</span>' +
           '<div><div style="font-size:13px;font-weight:500">' + e[1] + '</div>' +
           '<div style="font-size:12px;color:var(--muted)">' + e[2] + '</div></div></div>';
    });
    h += '</div>';

    h += '<div><div style="font-weight:600;font-size:13px;margin-bottom:10px">Fish-in cycle</div>';
    [
      ['💧', 'Seachem Prime',  'Detoxifies NH3 and NO2 for 24&ndash;48 h. Dose the full tank volume daily during spikes.'],
      ['🧪', 'Test kit',       'Test every 2 days. Do 25% water changes when NH3 or NO2 exceed 1 ppm.'],
    ].forEach(function(e) {
      h += '<div style="display:flex;align-items:flex-start;gap:8px;margin-bottom:9px">' +
           '<span style="font-size:17px;flex-shrink:0">' + e[0] + '</span>' +
           '<div><div style="font-size:13px;font-weight:500">' + e[1] + '</div>' +
           '<div style="font-size:12px;color:var(--muted)">' + e[2] + '</div></div></div>';
    });
    h += '</div></div></div>';
  }

  // === Quick Reference Tips ===
  h += '<div class="card">';
  h += '<div class="ctitle">Quick Reference Tips</div>';
  [
    ['❌', 'Never rinse filter media in tap water',        'Chlorine and chloramine kill the beneficial bacteria living in your filter. Always rinse in tank water only.'],
    ['❌', 'Never add untreated tap water directly',       'Treat with dechlorinator first. Even a small dose of chloramine can wipe out your cycle and harm fish.'],
    ['✅', 'Match temperature before adding water',        'Temperature shock stresses fish. Check the bucket temperature with a thermometer before pouring in.'],
    ['✅', 'Test in natural or white light',               'Colour-comparison test kits read wrong under yellow or warm LED lighting. Use daylight or cool white light.'],
    ['✅', 'Dose dechlorinator for the full tank volume',  'Seachem Prime can be dosed for the entire tank each time, not just the water being changed &mdash; it won\\'t harm fish at normal doses.'],
    ['✅', 'Log every test and water change',              'The app tracks trends over time. A single reading is less useful than a history of readings.'],
  ].forEach(function(t) {
    h += '<div style="display:flex;align-items:flex-start;gap:9px;margin-bottom:11px">' +
         '<span style="font-size:16px;flex-shrink:0">' + t[0] + '</span>' +
         '<div><div style="font-size:13px;font-weight:500">' + t[1] + '</div>' +
         '<div style="font-size:12px;color:var(--muted);margin-top:2px">' + t[2] + '</div></div></div>';
  });
  h += '</div>';

  // === Expenses ===
  var curr = get_pref().currency || '₹';
  var exp_entries = [];
  d.stock.forEach(function(e){ if (e.tank_id===tid && e.cost) exp_entries.push({cat:'Stock', date:e.added_date||'', cost:parseFloat(e.cost)||0}); });
  d.equip.forEach(function(e){ if (e.tank_id===tid && e.cost) exp_entries.push({cat:'Equipment', date:'', cost:parseFloat(e.cost)||0}); });
  d.treatment_log.forEach(function(e){ if (e.tank_id===tid && e.cost) exp_entries.push({cat:'Treatments', date:e.date||'', cost:parseFloat(e.cost)||0}); });
  (d.maint_log||[]).forEach(function(e){ if (e.tank_id===tid && e.cost) exp_entries.push({cat:'Maintenance', date:e.date||'', cost:parseFloat(e.cost)||0}); });
  h += '<div class="card"><div class="ctitle" style="margin-bottom:10px">Expenses</div>';
  if (!exp_entries.length) {
    h += '<div class="cinfo" style="font-size:13px">No costs logged yet. Add a cost when marking tasks done, logging treatments, or adding equipment and livestock.</div>';
  } else {
    var exp_total = exp_entries.reduce(function(s,e){ return s + e.cost; }, 0);
    h += '<div style="font-size:22px;font-weight:700;margin-bottom:12px">' + curr + exp_total.toFixed(0) + ' <span style="font-size:13px;font-weight:400;color:var(--muted)">total (this tank)</span></div>';
    var exp_cats = {};
    exp_entries.forEach(function(e){ exp_cats[e.cat] = (exp_cats[e.cat]||0) + e.cost; });
    var exp_colors = {Stock:'#4db8d4', Equipment:'#6b7280', Treatments:'#e05252', Maintenance:'#3ab87a'};
    Object.keys(exp_cats).forEach(function(cat){
      var pct = Math.round(exp_cats[cat] / exp_total * 100);
      h += '<div style="margin-bottom:8px"><div style="display:flex;justify-content:space-between;font-size:13px;margin-bottom:3px">' +
           '<span>' + cat + '</span><span style="font-weight:600">' + curr + exp_cats[cat].toFixed(0) + ' (' + pct + '%)</span></div>' +
           '<div style="height:6px;background:#eee;border-radius:3px"><div style="height:6px;background:' + (exp_colors[cat]||'var(--accent)') + ';border-radius:3px;width:' + pct + '%;"></div></div></div>';
    });
    // 6-month bar chart
    var now_d = new Date();
    var exp_months = [];
    for (var mi = 5; mi >= 0; mi--) {
      var md = new Date(now_d.getFullYear(), now_d.getMonth() - mi, 1);
      var ym = md.getFullYear() + '-' + (md.getMonth()+1 < 10 ? '0' : '') + (md.getMonth()+1);
      var mo_lbl = md.toLocaleString('default', {month:'short'});
      var mo_amt = exp_entries.filter(function(e){ return e.date && e.date.substring(0,7)===ym; }).reduce(function(s,e){ return s+e.cost; }, 0);
      exp_months.push({ym:ym, lbl:mo_lbl, amt:mo_amt});
    }
    var max_mo_amt = Math.max.apply(null, exp_months.map(function(m){ return m.amt; })) || 1;
    var best_mo = exp_months.reduce(function(a,b){ return b.amt > a.amt ? b : a; }, {amt:0, lbl:''});
    h += '<div style="margin-top:14px;font-size:12px;font-weight:600;color:var(--muted);text-transform:uppercase;letter-spacing:.5px;margin-bottom:8px">Last 6 months</div>';
    h += '<div style="display:grid;grid-template-columns:repeat(6,1fr);gap:4px;align-items:end;height:64px">';
    exp_months.forEach(function(m){
      var bar_h = max_mo_amt > 0 ? Math.max(4, Math.round(m.amt / max_mo_amt * 56)) : 4;
      var is_best = m.ym === best_mo.ym && best_mo.amt > 0;
      h += '<div style="display:flex;flex-direction:column;align-items:center;gap:1px">' +
           '<div style="font-size:9px;text-align:center;color:' + (is_best ? 'var(--accent)' : 'var(--muted)') + ';font-weight:' + (is_best ? '700' : '400') + '">' + (m.amt > 0 ? curr + Math.round(m.amt) : '') + '</div>' +
           '<div style="width:80%;background:' + (is_best ? 'var(--accent)' : '#c4d4e0') + ';border-radius:2px 2px 0 0;height:' + bar_h + 'px;min-width:8px"></div>' +
           '</div>';
    });
    h += '</div>';
    h += '<div style="display:grid;grid-template-columns:repeat(6,1fr);gap:4px;margin-top:2px">';
    exp_months.forEach(function(m){
      h += '<div style="font-size:9px;color:var(--muted);text-align:center">' + m.lbl + '</div>';
    });
    h += '</div>';
    if (best_mo.amt > 0) h += '<div style="margin-top:8px;font-size:12px;color:var(--muted)">Most expensive month: <strong>' + best_mo.lbl + '</strong> (' + curr + best_mo.amt.toFixed(0) + ')</div>';
  }
  h += '</div>';

  // === Blend Calculator — hidden for now (linked to Source Water) ===
  // var sw_bc = tank.source_water || {};
  // h += ... (blend calculator card) ...

  el.innerHTML = h;
  calc_wc(); calc_dose(); calc_gh(); calc_kh();
}

// ===== APP CORE =====
var cur_tab = 'dash';
var tk_brand = '';
var tk_test  = '';
function set_tk_brand(brand) { tk_brand = brand; tk_test = ''; r_tools(); }
function set_tk_test(test)   { tk_test  = test;               r_tools(); }
function calc_tk_bionix() {
  var el_th  = document.getElementById('tk_drops_th');
  var el_ca  = document.getElementById('tk_drops_ca');
  var el_res = document.getElementById('tk_results');
  if (!el_th || !el_ca || !el_res) return;
  var drops_th = parseInt(el_th.value) || 0;
  var drops_ca = parseInt(el_ca.value) || 0;
  if (drops_ca > drops_th) drops_ca = drops_th;
  var total_hard  = drops_th * 25;
  var calcium     = drops_ca * 10;
  var magnesium   = 6 * (drops_th - drops_ca);
  var ca_hard     = 2.5 * calcium;
  var mg_hard     = total_hard - ca_hard;
  var row = function(lbl, val, note) {
    return '<tr><td style="font-weight:500">' + lbl + '</td>' +
           '<td style="font-weight:700;color:var(--surf)">' + val + ' ppm</td>' +
           '<td style="font-size:12px;color:var(--muted)">' + (note||'') + '</td></tr>';
  };
  var h = '<div class="tw"><table>' +
    '<tr><th>Parameter</th><th>Result</th><th>Typical range (freshwater)</th></tr>' +
    row('Total Hardness (GH)', total_hard, '4&ndash;8 dGH (71&ndash;143 ppm) for most community fish') +
    row('Calcium (Ca)', calcium, '20&ndash;60 ppm ideal for planted tanks') +
    row('Magnesium (Mg)', magnesium, '5&ndash;20 ppm; Ca:Mg ratio ideally 3:1 to 5:1') +
    row('Calcium Hardness', ca_hard, 'Portion of total hardness from Ca') +
    row('Magnesium Hardness', mg_hard, 'Total hardness &minus; Calcium hardness') +
    '</table></div>';
  if (drops_th === 0 && drops_ca === 0) {
    h = '<p style="font-size:13px;color:var(--muted)">Enter the drops above to see your results.</p>';
  }
  el_res.innerHTML = h;
}
function calc_tk_kh() {
  var el_a = document.getElementById('tk_kh_a');
  var el_b = document.getElementById('tk_kh_b');
  var el_res = document.getElementById('tk_kh_results');
  if (!el_a || !el_b || !el_res) return;
  var a = parseInt(el_a.value);
  var b = parseInt(el_b.value);
  if (isNaN(b) || b <= 0) { el_res.innerHTML = '<p style="font-size:13px;color:var(--muted)">Enter values A and B above to see your results.</p>'; return; }
  if (isNaN(a) || a < 0) a = 0;
  var total_alk   = b * 25;
  var carb_alk    = 2 * a * 25;
  var bicarb_alk  = (b - 2 * a) * 25;
  var kh_dkh      = Math.round(total_alk / 17.86 * 10) / 10;
  var row = function(lbl, val, note) {
    return '<tr><td style="font-weight:500">' + lbl + '</td>' +
           '<td style="font-weight:700;color:var(--surf)">' + val + '</td>' +
           '<td style="font-size:12px;color:var(--muted)">' + (note||'') + '</td></tr>';
  };
  var kh_cls = kh_dkh < 2 ? 'color:var(--danger)' : kh_dkh > 12 ? 'color:var(--warn)' : 'color:var(--ok)';
  el_res.innerHTML = '<div class="tw"><table>' +
    '<tr><th>Parameter</th><th>Result</th><th>Reference</th></tr>' +
    row('Total Alkalinity', total_alk + ' ppm', 'KH in ppm (as CaCO3)') +
    '<tr><td style="font-weight:500">KH</td>' +
    '<td style="font-weight:700;' + kh_cls + '">' + kh_dkh + ' dKH</td>' +
    '<td style="font-size:12px;color:var(--muted)">Ideal: 3&ndash;8 dKH. Below 2 dKH risks pH crash.</td></tr>' +
    row('Carbonate Alkalinity', carb_alk + ' ppm CaCO3', 'From carbonate ions (CO3&sup2;&minus;)') +
    row('Bicarbonate Alkalinity', bicarb_alk + ' ppm CaCO3', 'From bicarbonate ions (HCO3&minus;)') +
    '</table></div>';
}
function render_tab() {
  upd_prev_bar();
  upd_fabs();
  if      (cur_tab === 'dash')  r_dash();
  else if (cur_tab === 'life')  r_life();
  else if (cur_tab === 'wlog')  r_wlog();
  else if (cur_tab === 'maint') r_maint();
  else if (cur_tab === 'recs')  r_recs();
  else if (cur_tab === 'tools') r_tools();
  else if (cur_tab === 'howto') r_howto();
}
function req_notif() {
  if (!('Notification' in window)) return;
  Notification.requestPermission().then(function(perm) {
    if (perm === 'granted') check_notifs();
    r_dash();
  });
}
function check_notifs() {
  if (!('Notification' in window) || Notification.permission !== 'granted') return;
  // Only fire once per calendar day
  var last_notif = localStorage.getItem('aq_last_notif') || '';
  if (last_notif === today_str()) return;
  var d = ld();
  var all_tanks = d.tanks.filter(function(t){ return !t.preview; });
  var overdue = [], due_soon = [];
  all_tanks.forEach(function(tank) {
    d.tasks.filter(function(x){ return x.tank_id === tank.id; }).forEach(function(t) {
      var dt = days_til(t.next_due);
      var label = all_tanks.length > 1 ? t.name + ' (' + tank.name + ')' : t.name;
      if (dt < 0)      overdue.push(label);
      else if (dt === 0) due_soon.push(label);
    });
  });
  var total = overdue.length + due_soon.length;
  if (!total) return;
  var all_names = overdue.concat(due_soon);
  var summary = [];
  if (overdue.length)  summary.push(overdue.length  + ' overdue');
  if (due_soon.length) summary.push(due_soon.length + ' due today');
  try {
    new Notification('AquaTracker — Maintenance Due', {
      body: summary.join(', ') + ': ' + all_names.slice(0,3).join(', ') + (total > 3 ? ' +' + (total - 3) + ' more' : ''),
      tag: 'aqt-maint'
    });
    localStorage.setItem('aq_last_notif', today_str());
  } catch(e) {}
}
function export_task_ics(id) {
  var d = ld(), task = d.tasks.find(function(t){ return t.id === id; }); if (!task) return;
  var tank = d.tanks.find(function(t){ return t.id === task.tank_id; });
  var tank_name = tank ? tank.name : 'Tank';
  var due_dt = task.next_due.replace(/-/g, '');
  var safe_name = task.name.replace(/[^\w\s-]/g, '').trim();
  var ics = 'BEGIN:VCALENDAR\\r\\nVERSION:2.0\\r\\nPRODID:-//AquaTracker//EN\\r\\n' +
    'BEGIN:VEVENT\\r\\n' +
    'UID:' + task.id + '@aquatracker\\r\\n' +
    'DTSTART;VALUE=DATE:' + due_dt + '\\r\\n' +
    'DTEND;VALUE=DATE:' + due_dt + '\\r\\n' +
    'SUMMARY:' + safe_name + ' (' + tank_name + ')\\r\\n' +
    'DESCRIPTION:AquaTracker maintenance task - every ' + task.freq + ' days\\r\\n' +
    'RRULE:FREQ=DAILY;INTERVAL=' + task.freq + '\\r\\n' +
    'BEGIN:VALARM\\r\\nTRIGGER:PT8H\\r\\nACTION:DISPLAY\\r\\n' +
    'DESCRIPTION:' + safe_name + ' due today\\r\\n' +
    'END:VALARM\\r\\n' +
    'END:VEVENT\\r\\nEND:VCALENDAR';
  var blob = new Blob([ics], {type:'text/calendar'});
  var url = URL.createObjectURL(blob);
  var a = document.createElement('a'); a.href = url;
  a.download = task.name.replace(/[^a-z0-9]/gi, '_').toLowerCase() + '.ics';
  a.click(); URL.revokeObjectURL(url);
}

function init() {
  build_sel();
  var d = ld(), tid = at();
  if (d.tanks.length && !d.tanks.find(function(t){ return t.id === tid; })) sat(d.tanks[0].id);
  var u = localStorage.getItem('aq_uname');
  var nav_u = document.getElementById('nav_uname');
  if (nav_u && u) nav_u.textContent = u;
  render_tab();
  check_notifs();
  // swipe right to close side panels
  ['diag_wiz', 'rec_wiz'].forEach(function(el_id) {
    var el = document.getElementById(el_id);
    if (!el) return;
    var sx = null;
    el.addEventListener('touchstart', function(e) { sx = e.touches[0].clientX; }, {passive: true});
    el.addEventListener('touchend', function(e) {
      if (sx === null) return;
      if (e.changedTouches[0].clientX - sx > 80) el.style.display = 'none';
      sx = null;
    }, {passive: true});
  });
}

document.getElementById('t_sel').addEventListener('change', function() { sat(this.value); upd_tank_badge(); render_tab(); });
document.querySelectorAll('.tab').forEach(function(btn) {
  btn.addEventListener('click', function() {
    document.querySelectorAll('.tab').forEach(function(b){ b.classList.remove('on'); });
    document.querySelectorAll('.panel').forEach(function(p){ p.classList.remove('on'); });
    btn.classList.add('on');
    cur_tab = btn.dataset.t;
    document.getElementById('p-' + cur_tab).classList.add('on');
    render_tab();
  });
});
if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js');

// ===== EMERGENCY SOS =====
var SOS_CARDS = {
  gasping: {
    title:'Fish gasping at surface',
    likely_cause:'Low oxygen or high ammonia/nitrite causing suffocation.',
    now:['Turn off CO2 immediately if running','Add an airstone or point a powerhead at the surface to increase oxygenation','Do a 25-30% water change with dechlorinated water','Test ammonia, nitrite, and pH right now'],
    next_24h:['Retest water in 4 hours — if ammonia or nitrite is still elevated, do another 25% change','Reduce feeding to zero for 24 hours','Check all fish for white spots or torn fins (secondary infection from stress)'],
    log_type:'Ammonia Spike'
  },
  ammonia_spike: {
    title:'Ammonia or nitrite spike',
    likely_cause:'New tank, dead animal, overfeeding, or filter failure.',
    now:['Do a 25-50% water change immediately','Add Seachem Prime (or equivalent) to detoxify ammonia for 24-48h','Find and remove any dead fish, uneaten food, or decomposing matter','Increase surface aeration'],
    next_24h:['Retest in 24 hours — if still elevated, do another 25% change','Cut feeding to once every 2 days','Do not clean filter media for at least 2 weeks — it carries the beneficial bacteria'],
    log_type:'Ammonia Spike'
  },
  ich: {
    title:'White spots (Ich / White Spot)',
    likely_cause:'Ichthyophthirius multifiliis parasite — triggered by stress or new fish introduction.',
    now:['Raise temperature gradually to 28-30°C (82-86°F) if fish tolerate it — speeds up parasite life cycle','Add aquarium salt: 1 tsp per 4 litres (unless you have scaleless fish or sensitive plants)','Dim tank lights to reduce fish stress'],
    next_24h:['Begin ich medication if no improvement in 24h (follow dosage on package)','Treat for minimum 10 days after last visible spot — parasites are still present in water','Vacuum the substrate thoroughly during water changes — infectious stage lives on the bottom'],
    log_type:'Ich'
  },
  fin_rot: {
    title:'Fin rot or torn fins',
    likely_cause:'Bacterial infection, often caused by poor water quality or aggression.',
    now:['Test water — fin rot almost always follows poor conditions','Do a 25% water change','Remove aggressive tankmates if fighting is suspected','Add aquarium salt to reduce bacterial load: 1 tsp per 4 litres'],
    next_24h:['Begin antibacterial treatment if fins look white/fuzzy or are receding rapidly','Check for aggression — split aggressive fish if needed','Increase water changes to every 2-3 days during treatment'],
    log_type:'Fin Rot'
  },
  death: {
    title:'Fish died unexpectedly',
    likely_cause:'Water quality crash, disease, or internal parasites are the most common causes.',
    now:['Remove the body immediately — decomposition spikes ammonia fast','Test ammonia, nitrite, and nitrate right now','Do a 25% water change regardless of test results','Check all remaining fish for symptoms: gasping, spots, clamped fins'],
    next_24h:['Monitor surviving fish closely for 48 hours','If multiple fish are affected, start full disease investigation','Retest water in 24 hours — if ammonia >0 in a cycled tank, something is wrong'],
    log_type:'Death'
  },
  not_eating: {
    title:'Fish not eating',
    likely_cause:'Stress, disease, bullying, wrong food, or water quality.',
    now:['Check water parameters — this is the first cause to rule out','Watch for bullying during feeding — the dominant fish may be scaring others away','Try a different food: live, frozen, or sinking pellets for bottom dwellers'],
    next_24h:['If still not eating in 48h, check closely for visible disease (spots, lesions, bloating)','Fast all fish for 1 day, then try small amounts of varied food','If a single fish is not eating but others are, isolate and observe'],
    log_type:'Not Eating'
  }
};
var _sos_key = null;
var _fabs_visible = false;
function upd_fabs() {
  var on_life = cur_tab === 'life';
  var sf = document.getElementById('sos_fab');
  var df = document.getElementById('diag_fab');
  var rf = document.getElementById('rec_fab');
  var tb = document.getElementById('fab_toggle');
  if (sf) sf.style.display = _fabs_visible ? 'flex' : 'none';
  if (df) df.style.display = (_fabs_visible && on_life) ? 'flex' : 'none';
  if (rf) rf.style.display = (_fabs_visible && on_life) ? 'flex' : 'none';
  if (tb) tb.innerHTML = _fabs_visible ? '&#x2715;' : '&#x2630;';
}
function tog_fabs() {
  _fabs_visible = !_fabs_visible;
  upd_fabs();
}
function open_sos() {
  var el = document.getElementById('sos_wiz');
  el.style.display = 'flex'; sos_step(0, null);
}
function close_sos() {
  document.getElementById('sos_wiz').style.display = 'none';
}
function sos_set(bh, fh) {
  document.getElementById('sos_wiz_body').innerHTML = bh;
  document.getElementById('sos_wiz_foot').innerHTML = fh;
}
function sos_step(step, key) {
  if (key) _sos_key = key;
  if (step === 0) {
    var options = [
      {key:'gasping',      icon:'&#x1F41F;', label:'Fish gasping at surface'},
      {key:'ammonia_spike',icon:'&#x26A0;',  label:'Ammonia or nitrite spike'},
      {key:'ich',          icon:'&#x1F535;', label:'White spots (Ich)'},
      {key:'fin_rot',      icon:'&#x1F4A5;', label:'Fin rot / torn fins'},
      {key:'death',        icon:'&#x274C;',  label:'Fish died unexpectedly'},
      {key:'not_eating',   icon:'&#x1F37D;', label:'Fish not eating'}
    ];
    var bh = '<p style="font-size:14px;font-weight:600;margin:0 0 14px">What&rsquo;s happening?</p><div style="display:flex;flex-direction:column;gap:8px">';
    options.forEach(function(o) {
      bh += '<button class="btn bg" data-k="' + o.key + '" onclick="sos_step(1,this.dataset.k)" style="display:flex;align-items:center;gap:10px;padding:12px 14px;text-align:left;font-size:14px">' +
            '<span style="font-size:22px;flex-shrink:0">' + o.icon + '</span><span>' + o.label + '</span></button>';
    });
    bh += '</div>';
    sos_set(bh, '<button class="btn bg" style="flex:1" onclick="close_sos()">Cancel</button>');
  } else if (step === 1) {
    var lr = last_r(at()), params_txt = '';
    if (lr) {
      params_txt = '<div style="background:#f8fafc;border-radius:8px;padding:10px 12px;font-size:13px;margin-bottom:14px">' +
        '<div style="font-weight:600;margin-bottom:4px">Last reading: ' + lr.date + '</div>' +
        (lr.ammonia!==null&&lr.ammonia!==undefined?'<div>Ammonia: <strong>' + lr.ammonia + ' ppm</strong></div>':'') +
        (lr.nitrite!==null&&lr.nitrite!==undefined?'<div>Nitrite: <strong>' + lr.nitrite + ' ppm</strong></div>':'') +
        (lr.ph!==null&&lr.ph!==undefined?'<div>pH: <strong>' + lr.ph + '</strong></div>':'') +
        '</div>' +
        '<p style="font-size:13px;margin-bottom:12px">Are these readings still accurate?</p>';
    } else {
      params_txt = '<div class="cwarn" style="font-size:13px;margin-bottom:14px">No water readings logged yet. Test your water first if possible.</div>';
    }
    sos_set(params_txt, '<button class="btn bd bs" style="flex:1" onclick="sos_step(2,null)">No / Skip</button><button class="btn bp" style="flex:1" onclick="sos_step(2,null)">Yes, proceed</button>');
  } else if (step === 2) {
    var card = SOS_CARDS[_sos_key]; if (!card) { close_sos(); return; }
    var bh = '<div style="font-size:16px;font-weight:700;margin-bottom:8px">' + card.title + '</div>' +
      '<div style="font-size:13px;color:var(--warn);font-weight:600;margin-bottom:12px">&#x1F4AC; Likely cause: ' + card.likely_cause + '</div>' +
      '<div style="font-size:13px;font-weight:700;margin-bottom:8px;color:var(--danger)">Do now:</div>' +
      '<ol style="margin:0 0 14px;padding-left:20px;font-size:13px">';
    card.now.forEach(function(s){ bh += '<li style="margin-bottom:6px">' + s + '</li>'; });
    bh += '</ol><div style="font-size:13px;font-weight:700;margin-bottom:8px">Next 24 hours:</div>' +
      '<ol style="margin:0 0 14px;padding-left:20px;font-size:13px">';
    card.next_24h.forEach(function(s){ bh += '<li style="margin-bottom:6px">' + s + '</li>'; });
    bh += '</ol>';
    sos_set(bh, '<button class="btn bg bs" style="flex:1" onclick="sos_step(0,null)">&#x2190; Back</button>' +
      '<button class="btn bp" style="flex:1" data-lt="' + card.log_type + '" onclick="close_sos();switch_tab(\\'maint\\')">Log this</button>');
  }
}

function open_diag_wizard() {
  var el = document.getElementById('diag_wiz');
  el.style.display = 'flex'; diag_step1();
}
function close_diag_wizard() {
  document.getElementById('diag_wiz').style.display = 'none';
}
function diag_wiz_set(bh, fh) {
  document.getElementById('diag_wiz_body').innerHTML = bh;
  document.getElementById('diag_wiz_foot').innerHTML = fh;
}
function diag_step1() {
  var salt = is_salt(at());
  var h = '<p style="font-size:13px;color:var(--muted);margin:0 0 14px">What would you like to diagnose?</p>';
  h += '<div style="display:flex;flex-direction:column;gap:10px">';
  h += '<button class="btn" onclick="diag_alg_list()" style="background:#eef8f0;border:2px solid #3ab87a;border-radius:12px;padding:16px;text-align:left;cursor:pointer">' +
       '<div style="font-size:22px;margin-bottom:4px">&#x1F33F;</div>' +
       '<div style="font-size:15px;font-weight:700;color:var(--deep)">Algae Issues</div>' +
       '<div style="font-size:12px;color:var(--muted);margin-top:2px">Identify the type of algae and get a step-by-step fix</div></button>';
  h += '<button class="btn" onclick="diag_dis_list()" style="background:#fff4f4;border:2px solid var(--danger);border-radius:12px;padding:16px;text-align:left;cursor:pointer">' +
       '<div style="font-size:22px;margin-bottom:4px">&#x1F41F;</div>' +
       '<div style="font-size:15px;font-weight:700;color:var(--deep)">Fish Disease</div>' +
       '<div style="font-size:12px;color:var(--muted);margin-top:2px">Identify the disease and get treatment steps</div></button>';
  if (!salt) {
    h += '<button class="btn" onclick="diag_plant_list()" style="background:#f0f7f0;border:2px solid #5aab6a;border-radius:12px;padding:16px;text-align:left;cursor:pointer">' +
         '<div style="font-size:22px;margin-bottom:4px">&#x1F331;</div>' +
         '<div style="font-size:15px;font-weight:700;color:var(--deep)">Plant Issue</div>' +
         '<div style="font-size:12px;color:var(--muted);margin-top:2px">Diagnose yellowing, holes, melting and other plant problems</div></button>';
  }
  h += '</div>';
  diag_wiz_set(h, '');
}
async function diag_alg_list() {
  var tid = at();
  diag_wiz_set('<div style="text-align:center;padding:30px;color:var(--muted);font-size:13px">Loading...</div>', '');
  var _comp = await api_get('/api/calc/risks?tid=' + tid);
  var risks = _comp ? _comp.algae_risks : [];
  var h = '';
  if (risks.length) {
    h += '<div style="background:#fef8e7;border-left:3px solid var(--warn);border-radius:0 8px 8px 0;padding:10px 12px;margin-bottom:14px">';
    h += '<div style="font-size:11px;font-weight:700;color:#8a5a00;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:6px">&#x26A0; Likely for your tank</div>';
    risks.forEach(function(r){
      var ad = _algae[r.id]; if (!ad) return;
      h += '<div style="display:flex;align-items:center;gap:8px;margin-bottom:4px">' +
           '<button class="btn bg bs" data-aid="' + r.id + '" onclick="diag_alg_detail(this.dataset.aid)" style="font-size:12px;font-weight:600;flex-shrink:0">' + esc(ad.name) + '</button>' +
           '<span style="font-size:11px;color:var(--muted)">' + esc(r.reason) + '</span></div>';
    });
    h += '</div>';
  }
  h += '<div style="font-size:11px;font-weight:700;color:var(--mid);text-transform:uppercase;letter-spacing:0.5px;margin-bottom:8px">All algae types</div>';
  var salt_tank = is_salt(tid);
  Object.keys(_algae).forEach(function(id){
    var ad = _algae[id];
    if (salt_tank && ad.type === 'fresh') return;
    if (!salt_tank && ad.type === 'salt') return;
    h += '<div data-aid="' + id + '" onclick="diag_alg_detail(this.dataset.aid)" style="padding:10px 12px;border:1px solid #e8ecf0;border-radius:8px;margin-bottom:6px;cursor:pointer">' +
         '<div style="font-size:13px;font-weight:600;color:var(--deep)">' + esc(ad.name) + '</div>' +
         '<div style="font-size:11px;color:var(--muted);margin-top:2px">' + esc(ad.appearance) + '</div></div>';
  });
  h += '<div style="margin-top:12px;padding:10px;background:#f4f6fa;border-radius:8px;text-align:center">' +
       '<div style="font-size:12px;color:var(--muted);margin-bottom:6px">Not sure what you see?</div>' +
       '<a href="https://www.google.com/search?tbm=isch&q=aquarium+algae+types" target="_blank" style="font-size:12px;color:var(--mid);font-weight:600">&#x1F50D; Browse aquarium algae on Google Images &#x2192;</a></div>';
  diag_wiz_set(h, '<button class="btn bg bs" style="flex:1" onclick="diag_step1()">&#x25C4; Back</button>');
}
function diag_alg_detail(id) {
  var ad = _algae[id]; if (!ad) return;
  var h = '';
  if (ad.img) {
    h += '<img id="diag_alg_img" src="' + esc(ad.img) + '" alt="' + esc(ad.name) + '" style="width:100%;max-height:180px;object-fit:cover;border-radius:8px;margin-bottom:12px;display:block">';
  }
  h += '<a href="https://www.google.com/search?tbm=isch&q=' + ad.search + '" target="_blank" style="display:flex;align-items:center;gap:6px;font-size:12px;color:var(--mid);font-weight:600;margin-bottom:14px;text-decoration:none">&#x1F50D; Search Google Images: ' + esc(ad.name) + ' &#x2192;</a>';
  h += '<div style="font-size:13px;font-weight:700;color:var(--deep);margin-bottom:4px">' + esc(ad.name) + '</div>';
  h += '<div style="font-size:12px;color:var(--muted);margin-bottom:12px;font-style:italic">' + esc(ad.appearance) + '</div>';
  h += '<div style="font-size:12px;font-weight:700;color:var(--mid);margin-bottom:4px">Causes</div>';
  h += '<ul style="margin:0 0 12px;padding-left:18px">';
  ad.causes.forEach(function(c){ h += '<li style="font-size:12px;color:var(--muted);margin-bottom:3px">' + esc(c) + '</li>'; });
  h += '</ul>';
  h += '<div style="font-size:12px;font-weight:700;color:var(--ok);margin-bottom:6px">How to fix it</div>';
  ad.fix.forEach(function(step, i){
    h += '<div style="display:flex;gap:8px;margin-bottom:6px;padding:8px 10px;background:#f0f9f3;border-radius:6px">' +
         '<span style="font-size:11px;font-weight:700;color:var(--ok);flex-shrink:0;padding-top:1px">' + (i+1) + '.</span>' +
         '<span style="font-size:12px;color:var(--deep)">' + esc(step) + '</span></div>';
  });
  h += '<div style="margin-top:10px;padding:8px 10px;background:#f4f6fa;border-radius:6px">';
  h += '<div style="font-size:11px;font-weight:700;color:var(--mid);margin-bottom:2px">Prevention</div>';
  h += '<div style="font-size:12px;color:var(--muted)">' + esc(ad.prevention) + '</div></div>';
  diag_wiz_set(h, '<button class="btn bg bs" style="flex:1" onclick="diag_alg_list()">&#x25C4; Back to list</button>');
  var diag_img = document.getElementById('diag_alg_img');
  if (diag_img) diag_img.onerror = function(){ this.style.display = 'none'; };
}
async function diag_dis_list() {
  var tid = at();
  diag_wiz_set('<div style="text-align:center;padding:30px;color:var(--muted);font-size:13px">Loading...</div>', '');
  var _comp = await api_get('/api/calc/risks?tid=' + tid);
  var risks = _comp ? _comp.disease_risks : [];
  var h = '';
  if (risks.length) {
    h += '<div style="background:#fff0f0;border-left:3px solid var(--danger);border-radius:0 8px 8px 0;padding:10px 12px;margin-bottom:14px">';
    h += '<div style="font-size:11px;font-weight:700;color:#8a0000;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:6px">&#x26A0; Likely for your tank</div>';
    risks.forEach(function(r){
      var dd = _dis[r.id]; if (!dd) return;
      h += '<div style="display:flex;align-items:center;gap:8px;margin-bottom:4px">' +
           '<button class="btn bd bs" data-did="' + r.id + '" onclick="diag_dis_detail(this.dataset.did)" style="font-size:12px;font-weight:600;flex-shrink:0">' + esc(dd.name) + '</button>' +
           '<span style="font-size:11px;color:var(--muted)">' + esc(r.reason) + '</span></div>';
    });
    h += '</div>';
  }
  h += '<div style="font-size:11px;font-weight:700;color:var(--mid);text-transform:uppercase;letter-spacing:0.5px;margin-bottom:8px">All diseases</div>';
  var salt_tank = is_salt(tid);
  Object.keys(_dis).forEach(function(id){
    var dd = _dis[id];
    if (salt_tank && dd.type === 'fresh') return;
    if (!salt_tank && dd.type === 'salt') return;
    h += '<div data-did="' + id + '" onclick="diag_dis_detail(this.dataset.did)" style="padding:10px 12px;border:1px solid #e8ecf0;border-radius:8px;margin-bottom:6px;cursor:pointer">' +
         '<div style="font-size:13px;font-weight:600;color:var(--deep)">' + esc(dd.name) + '</div>' +
         '<div style="font-size:11px;color:var(--muted);margin-top:2px;font-style:italic">' + esc(dd.symptom_tag) + '</div></div>';
  });
  h += '<div style="margin-top:12px;padding:10px;background:#f4f6fa;border-radius:8px;text-align:center">' +
       '<div style="font-size:12px;color:var(--muted);margin-bottom:6px">Not sure what you see?</div>' +
       '<a href="https://www.google.com/search?tbm=isch&q=fish+disease+symptoms" target="_blank" style="font-size:12px;color:var(--mid);font-weight:600">&#x1F50D; Browse fish diseases on Google Images &#x2192;</a></div>';
  diag_wiz_set(h, '<button class="btn bg bs" style="flex:1" onclick="diag_step1()">&#x25C4; Back</button>');
}
function diag_dis_detail(id) {
  var dd = _dis[id]; if (!dd) return;
  var d = ld(), tid = at();
  var lr = d.water.filter(function(w){ return w.tank_id === tid; }).sort(function(a,b){ return b.date.localeCompare(a.date); })[0];
  var h = '<a href="https://www.google.com/search?tbm=isch&q=' + dd.search + '" target="_blank" style="display:flex;align-items:center;gap:6px;font-size:12px;color:var(--mid);font-weight:600;margin-bottom:14px;text-decoration:none">&#x1F50D; Search Google Images: ' + esc(dd.name) + ' &#x2192;</a>';
  if (lr) {
    var warns = [];
    if (parseFloat(lr.ammonia) > 0) warns.push('Ammonia ' + lr.ammonia + ' ppm — toxic, suppresses immune system and worsens any infection');
    if (parseFloat(lr.nitrite) > 0) warns.push('Nitrite ' + lr.nitrite + ' ppm — toxic, stresses fish and makes treatment harder');
    if (parseFloat(lr.nitrate) > 40) warns.push('Nitrate ' + lr.nitrate + ' ppm — elevated, do a water change before or during treatment');
    if (warns.length) {
      h += '<div style="background:#fff3e0;border-left:3px solid var(--warn);border-radius:0 8px 8px 0;padding:10px 12px;margin-bottom:14px">';
      h += '<div style="font-size:11px;font-weight:700;color:#7a4500;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:5px">&#x26A0; Water quality caution (last log)</div>';
      warns.forEach(function(w){ h += '<div style="font-size:12px;color:#5a3000;margin-bottom:3px">&#x2022; ' + w + '</div>'; });
      h += '<div style="font-size:11px;color:var(--muted);margin-top:5px">Fix water quality first — most treatments work better in clean water.</div></div>';
    }
  }
  var sp_all = get_sp(d);
  var inv_stock = d.stock.filter(function(s){
    if (s.tank_id !== tid) return false;
    var sp = sp_all[s.species_id];
    return sp && (sp.type === 'Shrimp' || sp.type === 'Snail');
  });
  if (inv_stock.length) {
    var inv_names = inv_stock.map(function(s){ return s.display_name; });
    var unique_names = inv_names.filter(function(n, i){ return inv_names.indexOf(n) === i; });
    h += '<div style="background:#fff0f0;border-left:3px solid var(--danger);border-radius:0 8px 8px 0;padding:10px 12px;margin-bottom:14px">';
    h += '<div style="font-size:11px;font-weight:700;color:#8a0000;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:5px">&#x1F6A8; Invertebrates in this tank</div>';
    h += '<div style="font-size:12px;color:#5a0000;margin-bottom:5px">' + esc(unique_names.join(', ')) + '</div>';
    h += '<div style="font-size:12px;color:var(--deep);margin-bottom:3px">&#x2022; Copper-based medications are lethal to all shrimp and snails — never use in a tank with inverts</div>';
    h += '<div style="font-size:12px;color:var(--deep);margin-bottom:3px">&#x2022; Malachite green and potassium permanganate are harmful to invertebrates</div>';
    h += '<div style="font-size:12px;color:var(--deep);margin-bottom:3px">&#x2022; Salt is stressful for most freshwater shrimp — use with caution or avoid</div>';
    h += '<div style="font-size:12px;font-weight:600;color:#8a0000;margin-top:6px">Move shrimp and snails to a separate container before adding any medication to the main tank.</div>';
    h += '</div>';
  }
  h += '<div style="font-size:13px;font-weight:700;color:var(--deep);margin-bottom:2px">' + esc(dd.name) + '</div>';
  h += '<div style="font-size:11px;color:var(--muted);font-style:italic;margin-bottom:10px">' + esc(dd.symptom_tag) + '</div>';
  h += '<div style="font-size:12px;font-weight:700;color:var(--mid);margin-bottom:4px">Symptoms to confirm</div>';
  h += '<ul style="margin:0 0 12px;padding-left:18px">';
  dd.symptoms.forEach(function(s){ h += '<li style="font-size:12px;color:var(--muted);margin-bottom:3px">' + esc(s) + '</li>'; });
  h += '</ul>';
  h += '<div style="font-size:12px;font-weight:700;color:var(--mid);margin-bottom:4px">Cause</div>';
  h += '<div style="font-size:12px;color:var(--muted);margin-bottom:12px">' + esc(dd.causes) + '</div>';
  h += '<div style="font-size:12px;font-weight:700;color:var(--danger);margin-bottom:6px">Treatment steps</div>';
  dd.treatment.forEach(function(step, i){
    h += '<div style="display:flex;gap:8px;margin-bottom:6px;padding:8px 10px;background:#fff4f4;border-radius:6px">' +
         '<span style="font-size:11px;font-weight:700;color:var(--danger);flex-shrink:0;padding-top:1px">' + (i+1) + '.</span>' +
         '<span style="font-size:12px;color:var(--deep)">' + esc(step) + '</span></div>';
  });
  h += '<div style="margin-top:10px;padding:8px 10px;background:#f4f6fa;border-radius:6px">';
  h += '<div style="font-size:11px;font-weight:700;color:var(--mid);margin-bottom:2px">Prevention</div>';
  h += '<div style="font-size:12px;color:var(--muted)">' + esc(dd.prevention) + '</div></div>';
  diag_wiz_set(h, '<button class="btn bg bs" style="flex:1" onclick="diag_dis_list()">&#x25C4; Back to list</button><button class="btn bp bs" style="flex:1" data-did="' + id + '" onclick="open_treat_modal(at(),_dis[this.dataset.did].name)">&#x1F4CB; Log Treatment</button>');
}
async function diag_plant_list() {
  var tid = at();
  diag_wiz_set('<div style="text-align:center;padding:30px;color:var(--muted);font-size:13px">Loading...</div>', '');
  var _comp = await api_get('/api/calc/risks?tid=' + tid);
  var risks = _comp ? _comp.plant_risks : [];
  var h = '';
  if (risks.length) {
    h += '<div style="background:#f0f7f0;border-left:3px solid #5aab6a;border-radius:0 8px 8px 0;padding:10px 12px;margin-bottom:14px">';
    h += '<div style="font-size:11px;font-weight:700;color:#2a6a3a;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:6px">&#x26A0; Likely for your tank</div>';
    risks.forEach(function(r){
      var pd = _pldis[r.id]; if (!pd) return;
      h += '<div style="display:flex;align-items:center;gap:8px;margin-bottom:4px">' +
           '<button class="btn bs" data-pid="' + r.id + '" onclick="diag_plant_detail(this.dataset.pid)" style="font-size:12px;font-weight:600;flex-shrink:0;background:#5aab6a;color:#fff">' + esc(pd.name) + '</button>' +
           '<span style="font-size:11px;color:var(--muted)">' + esc(r.reason) + '</span></div>';
    });
    h += '</div>';
  }
  h += '<div style="font-size:12px;font-weight:700;color:var(--deep);margin-bottom:8px">All plant issues</div>';
  Object.keys(_pldis).forEach(function(id){
    var pd = _pldis[id];
    h += '<div data-pid="' + id + '" onclick="diag_plant_detail(this.dataset.pid)" style="padding:10px 12px;border:1px solid #d4e8d4;border-radius:8px;margin-bottom:6px;cursor:pointer">' +
         '<div style="font-size:13px;font-weight:700;color:var(--deep)">' + esc(pd.name) + '</div>' +
         '<div style="font-size:11px;color:var(--muted);font-style:italic;margin-top:2px">' + esc(pd.symptom_tag) + '</div></div>';
  });
  h += '<div style="margin-top:12px;text-align:center"><a href="https://www.google.com/search?tbm=isch&q=aquarium+plant+disease+symptoms" target="_blank" style="font-size:12px;color:var(--mid)">&#x1F50D; Browse plant issues on Google Images</a></div>';
  diag_wiz_set(h, '<button class="btn bg bs" style="flex:1" onclick="diag_step1()">&#x25C4; Back</button>');
}
function diag_plant_detail(id) {
  var pd = _pldis[id]; if (!pd) return;
  var tid = at(), d = ld();
  var lr = d.water.filter(function(w){ return w.tank_id === tid; }).sort(function(a,b){ return b.date.localeCompare(a.date); })[0];
  var h = '';
  if (lr) {
    var no3 = lr.nitrate !== null ? parseFloat(lr.nitrate) : null;
    var nh3 = lr.ammonia !== null ? parseFloat(lr.ammonia) : null;
    var gh  = lr.gh !== null ? parseFloat(lr.gh) : null;
    var warns = [];
    if (no3 !== null && no3 < 10) warns.push('Nitrate ' + no3 + ' ppm (low — nitrogen deficiency risk)');
    if (nh3 !== null && nh3 > 0)  warns.push('Ammonia ' + nh3 + ' ppm (elevated)');
    if (gh  !== null && gh  < 4)  warns.push('GH ' + gh + ' dGH (low — Ca/Mg deficiency risk)');
    if (warns.length) {
      h += '<div style="background:#fff8e6;border-left:3px solid var(--warn);border-radius:0 8px 8px 0;padding:9px 12px;margin-bottom:12px">';
      h += '<div style="font-size:11px;font-weight:700;color:#8a5a00;margin-bottom:4px">&#x26A0; Last water reading</div>';
      warns.forEach(function(w){ h += '<div style="font-size:12px;color:#6a4000">' + esc(w) + '</div>'; });
      h += '</div>';
    }
  }
  h += '<div style="font-size:13px;font-weight:700;color:var(--deep);margin-bottom:2px">' + esc(pd.name) + '</div>';
  h += '<div style="font-size:11px;color:var(--muted);font-style:italic;margin-bottom:10px">' + esc(pd.symptom_tag) + '</div>';
  h += '<div style="font-size:12px;font-weight:700;color:var(--mid);margin-bottom:4px">Possible causes</div>';
  h += '<ul style="margin:0 0 12px;padding-left:18px">';
  pd.causes.forEach(function(c){ h += '<li style="font-size:12px;color:var(--muted);margin-bottom:3px">' + esc(c) + '</li>'; });
  h += '</ul>';
  h += '<div style="font-size:12px;font-weight:700;color:#2a6a3a;margin-bottom:6px">Fix steps</div>';
  pd.fix.forEach(function(step, i){
    h += '<div style="display:flex;gap:8px;margin-bottom:6px;padding:8px 10px;background:#f0f7f0;border-radius:6px">' +
         '<span style="font-size:11px;font-weight:700;color:#2a6a3a;flex-shrink:0;padding-top:1px">' + (i+1) + '.</span>' +
         '<span style="font-size:12px;color:var(--deep)">' + esc(step) + '</span></div>';
  });
  h += '<div style="margin-top:10px;padding:8px 10px;background:#f4f6fa;border-radius:6px">';
  h += '<div style="font-size:11px;font-weight:700;color:var(--mid);margin-bottom:2px">Prevention</div>';
  h += '<div style="font-size:12px;color:var(--muted)">' + esc(pd.prevention) + '</div></div>';
  h += '<div style="margin-top:10px;text-align:center"><a href="https://www.google.com/search?tbm=isch&q=' + encodeURIComponent(pd.name + ' aquarium plant') + '" target="_blank" style="font-size:12px;color:var(--mid)">&#x1F50D; Google Images: ' + esc(pd.name) + '</a></div>';
  diag_wiz_set(h, '<button class="btn bg bs" style="flex:1" onclick="diag_plant_list()">&#x25C4; Back to list</button>');
}

// ===== REC WIZARD =====
function open_rec_wizard() {
  var el = document.getElementById('rec_wiz');
  if (el) { el.style.display = 'flex'; rec_step1(); }
}
function close_rec_wizard() {
  var el = document.getElementById('rec_wiz');
  if (el) el.style.display = 'none';
}
function rec_wiz_set(bh, fh) {
  var b = document.getElementById('rec_wiz_body'), f = document.getElementById('rec_wiz_foot');
  if (b) b.innerHTML = bh;
  if (f) f.innerHTML = fh;
}
function rec_step1() {
  var d = ld(), tid = at();
  var tank = d.tanks.find(function(t){ return t.id === tid; });
  if (!tank) { rec_wiz_set('<p style="font-size:13px;color:var(--muted)">Add a tank first.</p>', ''); return; }
  var salt = is_salt(tid), reef = is_reef(tid);
  var water = d.water.filter(function(e){ return e.tank_id === tid; }).sort(function(a,b){ return a.date < b.date ? -1 : 1; });
  var lw = water.length ? water[water.length - 1] : null;
  var h = '<div style="font-size:13px;font-weight:700;color:var(--deep);margin-bottom:12px">&#x1F4CB; ' + esc(tank.name) + ' &mdash; ' + Math.round(d_v(tank.gallons)) + ' ' + v_lbl() + '</div>';
  function p_row(label, val, unit, s, msg) {
    var ic = s === 'ok' ? '&#x2705;' : s === 'warn' ? '&#x26A0;' : '&#x274C;';
    var col = s === 'ok' ? 'var(--ok)' : s === 'warn' ? 'var(--warn)' : 'var(--danger)';
    var r = '<div style="display:flex;align-items:center;justify-content:space-between;padding:5px 0;border-bottom:1px solid #f5f5f5"><span style="font-size:13px">' + ic + ' <strong>' + label + '</strong></span><span style="font-size:13px;color:' + col + ';font-weight:600">' + val + (unit ? ' ' + unit : '') + '</span></div>';
    if (s !== 'ok' && msg) r += '<div style="font-size:12px;color:' + col + ';padding:2px 0 5px 22px">' + msg + '</div>';
    return r;
  }
  var has_danger = false, has_warn = false, rows = '';
  if (!lw) {
    h += '<div style="background:#fff8e1;border-left:3px solid var(--warn);padding:10px 12px;border-radius:0 6px 6px 0;font-size:13px;margin-bottom:14px">&#x26A0; No water test logged. Results will be based on tank size only.</div>';
  } else {
    var nh3 = lw.ammonia, no2 = lw.nitrite, no3 = lw.nitrate;
    if (nh3 != null) { var nh3s = nh3 > 1 ? 'danger' : nh3 > 0 ? 'warn' : 'ok'; if (nh3s === 'danger') has_danger = true; else if (nh3s === 'warn') has_warn = true; rows += p_row('Ammonia', nh3, 'ppm', nh3s, nh3 > 1 ? 'Dangerous &mdash; do not add stock' : 'Detectable &mdash; water change first'); }
    if (no2 != null) { var no2s = no2 > 1 ? 'danger' : no2 > 0 ? 'warn' : 'ok'; if (no2s === 'danger') has_danger = true; else if (no2s === 'warn') has_warn = true; rows += p_row('Nitrite', no2, 'ppm', no2s, no2 > 1 ? 'Dangerous &mdash; do not add stock' : 'Detectable &mdash; water change first'); }
    if (no3 != null) { var no3_lim = reef ? 5 : (salt ? 20 : 40); var no3_wlim = reef ? 2 : (salt ? 10 : 20); var no3s = no3 > no3_lim ? 'danger' : no3 > no3_wlim ? 'warn' : 'ok'; if (no3s === 'danger') has_danger = true; else if (no3s === 'warn') has_warn = true; rows += p_row('Nitrate', no3, 'ppm', no3s, no3 > no3_lim ? 'Very high &mdash; water change before adding stock' : 'Elevated &mdash; partial water change recommended'); }
    if (lw.ph     != null) rows += p_row('pH',          lw.ph,          '',      'ok', '');
    if (lw.temp_f != null) rows += p_row('Temperature', d_t(lw.temp_f), t_lbl(), 'ok', '');
    if (salt) {
      if (lw.salinity != null) { var sals = lw.salinity < 30 || lw.salinity > 38 ? 'danger' : lw.salinity < 33 || lw.salinity > 36 ? 'warn' : 'ok'; if (sals === 'danger') has_danger = true; else if (sals === 'warn') has_warn = true; rows += p_row('Salinity', lw.salinity, 'ppt', sals, sals === 'danger' ? 'Critically out of range (safe 33-36 ppt)' : 'Outside ideal range (target 33-36 ppt)'); }
    } else {
      if (lw.gh != null) rows += p_row('GH', lw.gh + ' dGH', '(' + Math.round(lw.gh * 17.9) + ' ppm)', 'ok', '');
    }
    if (rows) h += '<div style="margin-bottom:12px">' + rows + '</div>';
    if (has_danger)
      h += '<div style="background:#fde8e8;border-left:3px solid var(--danger);padding:10px 12px;border-radius:0 6px 6px 0;font-size:13px;color:#a01818;font-weight:600;margin-bottom:14px">&#x274C; Fix dangerous parameters before adding any stock.</div>';
    else if (has_warn)
      h += '<div style="background:#fff8e1;border-left:3px solid var(--warn);padding:10px 12px;border-radius:0 6px 6px 0;font-size:13px;color:#7a5c00;margin-bottom:14px">&#x26A0; Some parameters are borderline. A water change is recommended first.</div>';
    else
      h += '<div style="background:#eaf8f1;border-left:3px solid var(--ok);padding:10px 12px;border-radius:0 6px 6px 0;font-size:13px;color:#1a5c3a;font-weight:600;margin-bottom:14px">&#x2705; Water looks good &mdash; safe to add new stock.</div>';
  }
  rec_wiz_set(h, '<button class="btn bp" style="flex:1" onclick="rec_step2()">Choose what to add &#x25B6;</button>');
}
function rec_step2() {
  var d = ld(), tid = at();
  var salt = is_salt(tid);
  var h = '<p style="font-size:13px;color:var(--muted);margin:0 0 14px">Tick the types you are interested in, then tap Find Matches.</p>';
  if (salt) {
    h += '<div style="font-size:13px;font-weight:700;color:var(--deep);margin-bottom:8px">&#x1F41F; Fish</div>';
    var salt_fish_role = ['Clownfish','Tangs','Gobies','Wrasses','Blennies','Cardinalfish','Damsels & Chromis','Angelfish'];
    h += '<div style="display:grid;grid-template-columns:1fr 1fr;gap:6px;margin-bottom:16px">';
    salt_fish_role.forEach(function(c){ h += '<label style="display:flex;align-items:center;gap:8px;font-size:13px;padding:8px 10px;border:1px solid #e0e0e0;border-radius:8px;cursor:pointer;background:#fafafa"><input type="checkbox" data-cat="ls" value="' + esc(c) + '" style="width:16px;height:16px;flex-shrink:0"> ' + esc(c) + '</label>'; });
    h += '</div>';
    h += '<div style="font-size:13px;font-weight:700;color:var(--deep);margin-bottom:8px">&#x1FAB8; Corals &amp; Anemones</div>';
    var salt_corals = ['Corals (LPS)','Corals (SPS)','Soft Corals','Anemones'];
    h += '<div style="display:grid;grid-template-columns:1fr 1fr;gap:6px;margin-bottom:16px">';
    salt_corals.forEach(function(c){ h += '<label style="display:flex;align-items:center;gap:8px;font-size:13px;padding:8px 10px;border:1px solid #e0e0e0;border-radius:8px;cursor:pointer;background:#fafafa"><input type="checkbox" data-cat="ls" value="' + esc(c) + '" style="width:16px;height:16px;flex-shrink:0"> ' + esc(c) + '</label>'; });
    h += '</div>';
    h += '<div style="font-size:13px;font-weight:700;color:var(--deep);margin-bottom:8px">&#x1F990; Invertebrates</div>';
    var salt_inverts = ['Shrimp','Clean Up Crew','Invertebrates'];
    h += '<div style="display:grid;grid-template-columns:1fr 1fr;gap:6px">';
    salt_inverts.forEach(function(c){ h += '<label style="display:flex;align-items:center;gap:8px;font-size:13px;padding:8px 10px;border:1px solid #e0e0e0;border-radius:8px;cursor:pointer;background:#fafafa"><input type="checkbox" data-cat="ls" value="' + esc(c) + '" style="width:16px;height:16px;flex-shrink:0"> ' + esc(c) + '</label>'; });
    h += '</div>';
  } else {
    h += '<div style="font-size:13px;font-weight:700;color:var(--deep);margin-bottom:8px">&#x1F41F; Livestock</div>';
    h += '<div style="font-size:11px;font-weight:700;color:var(--muted);text-transform:uppercase;letter-spacing:.05em;margin-bottom:6px">By Tank Type</div>';
    var ls_tank_type = ['Peaceful Community','Semi-Aggressive','Aggressive / Specialist'];
    h += '<div style="display:grid;grid-template-columns:1fr 1fr;gap:6px;margin-bottom:12px">';
    ls_tank_type.forEach(function(c){ h += '<label style="display:flex;align-items:center;gap:8px;font-size:13px;padding:8px 10px;border:1px solid #e0e0e0;border-radius:8px;cursor:pointer;background:#fafafa"><input type="checkbox" data-cat="ls" value="' + esc(c) + '" style="width:16px;height:16px;flex-shrink:0"> ' + esc(c) + '</label>'; });
    h += '</div>';
    h += '<div style="font-size:11px;font-weight:700;color:var(--muted);text-transform:uppercase;letter-spacing:.05em;margin-bottom:6px">By Role</div>';
    var ls_role = ['Schooling Fish','Bottom Dwellers','Algae Eaters','Shrimp','Snails','Crayfish','Livebearers','Centerpiece Fish'];
    h += '<div style="display:grid;grid-template-columns:1fr 1fr;gap:6px;margin-bottom:16px">';
    ls_role.forEach(function(c){ h += '<label style="display:flex;align-items:center;gap:8px;font-size:13px;padding:8px 10px;border:1px solid #e0e0e0;border-radius:8px;cursor:pointer;background:#fafafa"><input type="checkbox" data-cat="ls" value="' + esc(c) + '" style="width:16px;height:16px;flex-shrink:0"> ' + esc(c) + '</label>'; });
    h += '</div>';
    h += '<div style="font-size:13px;font-weight:700;color:var(--deep);margin-bottom:8px">&#x1F33F; Plants</div>';
    var pl_cats = ['Easy / No CO2','Background & Stem','Foreground & Carpet','Floating','Emersed / Riparian'];
    h += '<div style="display:grid;grid-template-columns:1fr 1fr;gap:6px">';
    pl_cats.forEach(function(c){ h += '<label style="display:flex;align-items:center;gap:8px;font-size:13px;padding:8px 10px;border:1px solid #e0e0e0;border-radius:8px;cursor:pointer;background:#fafafa"><input type="checkbox" data-cat="pl" value="' + esc(c) + '" style="width:16px;height:16px;flex-shrink:0"> ' + esc(c) + '</label>'; });
    h += '</div>';
  }
  rec_wiz_set(h, '<button class="btn bg bs" style="flex:1" onclick="rec_step1()">&#x25C4; Back</button><button class="btn bp" style="flex:2" onclick="rec_find_matches()">Find Matches &#x1F50D;</button>');
}
function rec_find_matches() {
  var body_el = document.getElementById('rec_wiz_body');
  if (!body_el) return;
  var checked_ls = [], checked_pl = [];
  body_el.querySelectorAll('input[type="checkbox"]:checked').forEach(function(inp) {
    if (inp.dataset.cat === 'ls') checked_ls.push(inp.value);
    else checked_pl.push(inp.value);
  });
  if (!checked_ls.length && !checked_pl.length) {
    body_el.insertAdjacentHTML('afterbegin', '<p style="color:var(--danger);font-size:13px;margin:0 0 10px">Please select at least one category.</p>');
    return;
  }
  var d = ld(), tid = at();
  var tank = d.tanks.find(function(t){ return t.id === tid; });
  if (!tank) return;
  var water = d.water.filter(function(e){ return e.tank_id === tid; }).sort(function(a,b){ return a.date < b.date ? -1 : 1; });
  var lw = water.length ? water[water.length - 1] : null;
  var salt = is_salt(tid), reef = is_reef(tid);
  var last_t = lw ? lw.temp_f : null, last_ph = lw ? lw.ph : null, last_gh = lw ? lw.gh : null, last_sal = lw ? lw.salinity : null;
  var cur_sk = d.stock.filter(function(s){ return s.tank_id === tid; }).map(function(s){ return s.species_id; });
  var cur_pl = d.plants.filter(function(p){ return p.tank_id === tid; }).map(function(p){ return p.plant_id; });
  var lights = d.equip.filter(function(x){ return x.tank_id === tid && x.type === 'Light' && x.config; });
  var total_w = lights.reduce(function(s,x){ return s + (x.config.watts || 0); }, 0);
  var lrank = {Low:1, Medium:2, High:3};
  var light_lv = total_w >= 50 ? 'High' : total_w >= 25 ? 'Medium' : 'Low';
  var has_co2 = d.equip.some(function(x){ return x.tank_id === tid && x.type === 'CO2 System'; });
  var sp_all = get_sp(d, tid);
  var LS_GRP = {
    'Peaceful Community':    ['neon_tetra','cardinal_tetra','rummy_nose_tetra','lemon_tetra','glowlight_tetra','ember_tetra','harlequin_rasbora','chili_rasbora','celestial_pearl_danio','zebra_danio','pearl_danio','medaka','blue_medaka','white_medaka','koi_medaka','boesemani_rainbow','neon_rainbowfish','red_cherry_barb','clown_killifish','guppy','molly','platy','swordtail','endlers_livebearer','white_cloud_minnow','honey_gourami','sparkling_gourami','pearl_gourami','african_dwarf_frog','corydoras','panda_corydoras','pygmy_corydoras','hillstream_loach','kuhli_loach','otocinclus','cherry_shrimp','amano_shrimp','ghost_shrimp','crystal_shrimp','blue_velvet_shrimp','snowball_shrimp','bamboo_shrimp','nerite_snail','mystery_snail','ramshorn_snail','trumpet_snail','black_neon_tetra','pristella_tetra','silvertip_tetra','peppered_corydoras','sterbai_corydoras','moonlight_gourami','thick_lipped_gourami','odessa_barb','giant_danio','filament_barb','malabar_danio','checker_barb','black_ruby_barb','roseline_shark','indian_glass_fish','zebra_nerite','horned_nerite','red_racer_nerite','rabbit_snail','black_devil_snail','pagoda_snail','spike_apple_snail','trapdoor_snail','bladder_snail','pond_snail','ivory_mystery','gold_mystery','chocolate_rabbit_snail','winged_nerite','blue_dream_shrimp','yellow_shrimp','orange_sakura_shrimp','green_jade_shrimp','black_rose_shrimp','bloody_mary_shrimp','orange_rili_shrimp','red_rili_shrimp','blue_rili_shrimp','chocolate_shrimp','blue_bolt_shrimp','black_king_kong_shrimp','shadow_panda_shrimp','pinto_shrimp','super_tiger_shrimp','blue_tiger_shrimp','orange_tiger_shrimp','red_fancy_tiger_shrimp','vampire_shrimp','babaulti_shrimp','malawa_shrimp','sulawesi_cardinal_shrimp','rubber_lip_pleco','clown_pleco','albino_bristlenose_pleco','longfin_bristlenose_pleco','parotocinclus','pitbull_pleco','whiptail_catfish','twig_catfish','snowball_pleco','gold_nugget_pleco','blue_phantom_pleco','green_phantom_pleco','chocolate_pleco','spotted_pleco','rosy_loach','sewellia_loach','gastromyzon_loach','reticulated_hillstream_loach','black_molly','dalmatian_molly','gold_molly','balloon_molly','sailfin_molly','lyretail_molly','sunset_platy','blue_wag_platy','highfin_platy','mickey_mouse_platy','red_swordtail','green_swordtail','pineapple_swordtail','highfin_swordtail','lyretail_swordtail','moscow_guppy','tuxedo_guppy','cobra_guppy','limia'],
    'Semi-Aggressive':       ['betta','dwarf_gourami','blue_gourami','red_tail_shark','dwarf_puffer','indian_puffer','black_skirt_tetra','serpae_tetra','congo_tetra','rosy_barb','tiger_barb','scarlet_badis','siamese_algae_eater','flying_fox','bristlenose_pleco','yoyo_loach','clown_loach','ram_cichlid','bolivian_ram','electric_blue_ram','firemouth_cichlid','assassin_snail','paradise_fish','kissing_gourami','tinfoil_barb','giant_gourami','giant_apple_snail','chinese_algae_eater','florida_flagfish','halfbeak','wrestling_halfbeak','gambusia','xenotoca_eiseni','whisker_shrimp'],
    'Aggressive / Specialist':['oscar','convict_cichlid','african_cichlid','peacock_cichlid','angelfish','discus','pike_livebearer'],
    'Schooling Fish':        ['neon_tetra','cardinal_tetra','rummy_nose_tetra','lemon_tetra','glowlight_tetra','black_skirt_tetra','serpae_tetra','ember_tetra','congo_tetra','harlequin_rasbora','chili_rasbora','celestial_pearl_danio','zebra_danio','pearl_danio','medaka','blue_medaka','white_medaka','koi_medaka','boesemani_rainbow','neon_rainbowfish','rosy_barb','red_cherry_barb','tiger_barb','clown_killifish','scarlet_badis','black_neon_tetra','pristella_tetra','silvertip_tetra','odessa_barb','giant_danio','filament_barb','tinfoil_barb','malabar_danio','checker_barb','black_ruby_barb','indian_glass_fish','roseline_shark'],
    'Bottom Dwellers':       ['corydoras','panda_corydoras','pygmy_corydoras','kuhli_loach','yoyo_loach','clown_loach','hillstream_loach','peppered_corydoras','sterbai_corydoras'],
    'Algae Eaters':          ['otocinclus','siamese_algae_eater','flying_fox','bristlenose_pleco','common_pleco','rubber_lip_pleco','clown_pleco','albino_bristlenose_pleco','longfin_bristlenose_pleco','parotocinclus','pitbull_pleco','whiptail_catfish','twig_catfish','snowball_pleco','zebra_pleco','tiger_pleco','gold_nugget_pleco','blue_phantom_pleco','green_phantom_pleco','blue_eyed_pleco','chocolate_pleco','spotted_pleco','sailfin_pleco','royal_pleco','sewellia_loach','gastromyzon_loach','reticulated_hillstream_loach','chinese_algae_eater','florida_flagfish','rosy_loach'],
    'Shrimp':                ['cherry_shrimp','amano_shrimp','ghost_shrimp','crystal_shrimp','blue_velvet_shrimp','snowball_shrimp','bamboo_shrimp','blue_dream_shrimp','yellow_shrimp','orange_sakura_shrimp','green_jade_shrimp','black_rose_shrimp','bloody_mary_shrimp','orange_rili_shrimp','red_rili_shrimp','blue_rili_shrimp','chocolate_shrimp','blue_bolt_shrimp','black_king_kong_shrimp','shadow_panda_shrimp','pinto_shrimp','super_tiger_shrimp','blue_tiger_shrimp','orange_tiger_shrimp','red_fancy_tiger_shrimp','vampire_shrimp','whisker_shrimp','babaulti_shrimp','malawa_shrimp','sulawesi_cardinal_shrimp'],
    'Crayfish':              ['cpo_crayfish','brazos_dwarf_crayfish','cajun_dwarf_crayfish','electric_blue_crayfish','marbled_crayfish','white_specter_crayfish','red_swamp_crayfish','red_claw_crayfish'],
    'Snails':                ['nerite_snail','mystery_snail','assassin_snail','ramshorn_snail','trumpet_snail','zebra_nerite','horned_nerite','red_racer_nerite','rabbit_snail','black_devil_snail','pagoda_snail','spike_apple_snail','giant_apple_snail','trapdoor_snail','bladder_snail','pond_snail','ivory_mystery','gold_mystery','chocolate_rabbit_snail','winged_nerite'],
    'Livebearers':           ['guppy','molly','platy','swordtail','endlers_livebearer','white_cloud_minnow','black_molly','dalmatian_molly','gold_molly','balloon_molly','sailfin_molly','lyretail_molly','sunset_platy','blue_wag_platy','highfin_platy','mickey_mouse_platy','red_swordtail','green_swordtail','pineapple_swordtail','highfin_swordtail','lyretail_swordtail','moscow_guppy','tuxedo_guppy','cobra_guppy','halfbeak','wrestling_halfbeak','gambusia','limia','xenotoca_eiseni','pike_livebearer'],
    'Centerpiece Fish':      ['betta','honey_gourami','dwarf_gourami','sparkling_gourami','pearl_gourami','blue_gourami','angelfish','discus','dwarf_puffer','red_tail_shark','african_dwarf_frog','paradise_fish','moonlight_gourami','kissing_gourami','thick_lipped_gourami','giant_gourami'],
  };
  var LS_GRP_SALT = {
    'Clownfish':         ['ocellaris_clownfish','percula_clownfish','black_ocellaris_clownfish','maroon_clownfish','tomato_clownfish','cinnamon_clownfish'],
    'Tangs':             ['blue_tang','yellow_tang','sailfin_tang','purple_tang','tomini_tang','kole_tang','convict_tang','achilles_tang','powder_blue_tang','powder_brown_tang','naso_tang','blonde_naso_tang'],
    'Angelfish':         ['coral_beauty','flame_angelfish','lemon_peel_angelfish','cherub_pygmy_angelfish','bicolor_angelfish','emperor_angelfish','koran_angelfish','french_angelfish'],
    'Gobies':            ['firefish_goby','purple_firefish_goby','yellow_watchman_goby','tiger_watchman_goby','clown_goby','neon_goby','citron_goby','wheeler_goby','yasha_haze_goby','black_ray_shrimp_goby','dracula_goby','rainfordi_goby'],
    'Wrasses':           ['six_line_wrasse','yellow_coris_wrasse','melanurus_wrasse','carpenter_wrasse','dragon_wrasse','leopard_wrasse','mystery_wrasse','fairy_wrasse','canary_wrasse','lubbock_wrasse'],
    'Blennies':          ['tailspot_blenny','lawnmower_blenny','bicolor_blenny','midas_blenny','sailfin_blenny','algae_blenny','black_combtooth_blenny','striped_blenny'],
    'Cardinalfish':      ['bangaii_cardinalfish','pajama_cardinalfish','threadfin_cardinalfish','spotted_cardinalfish'],
    'Damsels & Chromis': ['green_chromis','blue_reef_chromis','domino_damsel','blue_damsel','yellowtail_damsel','threestripe_damsel','azure_damsel','talbot_damsel'],
    'Corals (LPS)':      ['torch_coral','hammer_coral','frogspawn_coral','hammer_wall_coral','bubble_coral','open_brain_coral','lobophyllia_brain_coral','elegance_coral','candy_cane_coral','duncan_coral','blastomussa','chalice_coral','micromussa','acan_coral','plate_coral','scroll_coral'],
    'Corals (SPS)':      ['acropora','montipora','stylophora','pocillopora','seriatopora','porites','pavona','anacropora','psammocora'],
    'Soft Corals':       ['mushroom_coral','ricordea_mushroom','yuma_mushroom','leather_coral','devils_hand_coral','star_polyps','kenya_tree_coral','cauliflower_soft_coral','clove_polyp','pulsing_xenia','colt_coral','zoanthids','palythoa','encrusting_gorgonian','purple_plume_gorgonian'],
    'Anemones':          ['bubble_tip_anemone','long_tentacle_anemone','carpet_anemone'],
    'Shrimp':            ['scarlet_cleaner_shrimp','blood_shrimp','peppermint_shrimp','pistol_shrimp','harlequin_shrimp','sexy_shrimp','camelback_shrimp','banded_coral_shrimp','ghost_shrimp'],
    'Clean Up Crew':     ['emerald_crab','blue_leg_hermit','scarlet_hermit','halloween_hermit','electric_orange_hermit','turbo_snail','nassarius_snail','astrea_snail','trochus_snail','cerith_snail','nerite_snail','margarita_snail','fighting_conch','tiger_conch','brittle_star','serpent_star','sea_cucumber','sand_sifting_star'],
    'Invertebrates':     ['mantis_shrimp','sally_lightfoot_crab','porcelain_anemone_crab','pom_pom_crab','arrow_crab','horseshoe_crab','tuxedo_urchin','longspine_urchin','shortspine_urchin','blue_linkia_star','maxima_clam','squamosa_clam','derasa_clam','flame_scallop','feather_duster','christmas_tree_worm','tube_worm'],
  };
  var T_CAU = 4, P_CAU = 0.5, G_CAU = 2, S_CAU = 2;
  function chk_ls(key) {
    var sp = sp_all[key];
    if (!sp || cur_sk.indexOf(key) !== -1) return null;
    var cau = [], inc = [];
    if (tank.gallons < sp.min_gal) inc.push('Needs ' + d_v(sp.min_gal) + '+ ' + v_lbl() + ' (tank is ' + d_v(tank.gallons) + ' ' + v_lbl() + ')');
    if (last_t !== null) {
      if (last_t < sp.tmin - T_CAU || last_t > sp.tmax + T_CAU) inc.push('Temp ' + d_t(last_t) + t_lbl() + ' outside range (' + d_t(sp.tmin) + '&ndash;' + d_t(sp.tmax) + t_lbl() + ')');
      else if (last_t < sp.tmin || last_t > sp.tmax) cau.push('Temp ' + d_t(last_t) + t_lbl() + ' borderline (ideal ' + d_t(sp.tmin) + '&ndash;' + d_t(sp.tmax) + t_lbl() + ')');
    }
    if (last_ph !== null) {
      if (last_ph < sp.pmin - P_CAU || last_ph > sp.pmax + P_CAU) inc.push('pH ' + last_ph + ' outside range (' + sp.pmin + '&ndash;' + sp.pmax + ')');
      else if (last_ph < sp.pmin || last_ph > sp.pmax) cau.push('pH ' + last_ph + ' borderline (ideal ' + sp.pmin + '&ndash;' + sp.pmax + ')');
    }
    if (salt) {
      if (last_sal !== null) {
        if (last_sal < sp.gmin - S_CAU || last_sal > sp.gmax + S_CAU) inc.push('Salinity ' + last_sal + ' ppt outside range (' + sp.gmin + '&ndash;' + sp.gmax + ' ppt)');
        else if (last_sal < sp.gmin || last_sal > sp.gmax) cau.push('Salinity ' + last_sal + ' ppt borderline (ideal ' + sp.gmin + '&ndash;' + sp.gmax + ' ppt)');
      }
      if (reef && sp.reef_safe === false) inc.push('Not reef safe &mdash; will harm corals or invertebrates');
      else if (reef && sp.reef_safe === 'with_caution') cau.push('Reef safe with caution &mdash; may nip at corals');
      if (!reef && sp.type === 'coral') inc.push('Corals require a reef tank setup');
    } else {
      if (last_gh !== null) {
        if (last_gh < sp.gmin - G_CAU || last_gh > sp.gmax + G_CAU) inc.push('GH ' + last_gh + ' dGH outside range (' + sp.gmin + '&ndash;' + sp.gmax + ' dGH)');
        else if (last_gh < sp.gmin || last_gh > sp.gmax) cau.push('GH ' + last_gh + ' dGH borderline (ideal ' + sp.gmin + '&ndash;' + sp.gmax + ' dGH)');
      }
    }
    cur_sk.forEach(function(ek) {
      var es = sp_all[ek];
      if (es && es.incompat && es.incompat[key]) inc.push(esc(es.incompat[key]));
      if (sp.incompat && sp.incompat[ek]) inc.push(esc(sp.incompat[ek]));
    });
    if (sp.hard_reason && !inc.length && !cau.length) cau.push(esc(sp.hard_reason));
    return {name:sp.name, note:sp.note||'', level:sp.level||'', cau:cau, inc:inc};
  }
  function chk_pl(key) {
    var pl = _pl[key];
    if (!pl || cur_pl.indexOf(key) !== -1) return null;
    var cau = [], inc = [];
    if (pl.co2 && !has_co2) inc.push('Needs CO2 injection');
    var need_r = lrank[pl.light] || 1, avail_r = lrank[light_lv] || 1;
    if (need_r > avail_r + 1) inc.push('Needs ' + pl.light + ' light (tank has ' + light_lv + ')');
    else if (need_r > avail_r) cau.push('Prefers ' + pl.light + ' light &mdash; will grow slowly under ' + light_lv);
    return {name:pl.name, note:pl.note||'', level:pl.diff||'Easy', cau:cau, inc:inc};
  }
  function r_card(r) {
    var ii = r.inc.length > 0, ic = !ii && r.cau.length > 0;
    var em = ii ? '&#x274C;' : ic ? '&#x26A0;' : '&#x2705;';
    var bg = ii ? '#fff5f5' : ic ? '#fffbf0' : '#f8fffe';
    var bd = ii ? '#fbc4c4' : ic ? '#ffe0a0' : '#b2ecd4';
    var h = '<div style="background:' + bg + ';border:1px solid ' + bd + ';border-radius:8px;padding:10px 12px;margin-bottom:7px">';
    h += '<div style="font-size:13px;font-weight:700">' + em + ' ' + esc(r.name);
    if (r.level) h += '<span style="background:#e8e8e8;color:#555;font-size:11px;padding:1px 6px;border-radius:3px;margin-left:5px">' + r.level + '</span>';
    h += '</div>';
    if (ii) h += '<div style="font-size:12px;color:#a01818;margin-top:3px"><strong>Not suitable:</strong> ' + r.inc[0] + '</div>';
    else if (ic) h += '<div style="font-size:12px;color:#8a5a00;margin-top:3px"><strong>Caution:</strong> ' + r.cau[0] + '</div>';
    if (r.note && !ii) h += '<div style="font-size:12px;color:var(--muted);margin-top:3px">' + esc(r.note) + '</div>';
    return h + '</div>';
  }
  function r_sec(title, icon, items) {
    if (!items.length) return '';
    items.sort(function(a,b){ return (a.inc.length?2:a.cau.length?1:0) - (b.inc.length?2:b.cau.length?1:0); });
    var h = '<div style="margin-bottom:20px"><div style="font-size:13px;font-weight:700;color:var(--deep);margin-bottom:8px;padding-bottom:5px;border-bottom:1px solid #f0f0f0">' + icon + ' ' + esc(title) + '</div>';
    items.forEach(function(r){ h += r_card(r); });
    return h + '</div>';
  }
  var h = '';
  var ls_grp_active = salt ? LS_GRP_SALT : LS_GRP;
  checked_ls.forEach(function(cat) { h += r_sec(cat, '&#x1F41F;', (ls_grp_active[cat]||[]).map(chk_ls).filter(Boolean).filter(function(r){ return r.inc.length === 0; })); });
  if (!salt) {
    var PL_CAT_MAP = {
      'Easy / No CO2':      ['Anubias','Bucephalandra','Java Fern','Mosses','Cryptocoryne'],
    'Background & Stem':  ['Swords & Rosettes','Stem Plants'],
    'Foreground & Carpet':['Foreground & Carpet'],
    'Floating':           ['Floating'],
    'Emersed / Riparian': ['Riparian / Emersed'],
  };
  checked_pl.forEach(function(cat) {
    var groups = PL_CAT_MAP[cat] || [cat];
    h += r_sec(cat, '&#x1F33F;', Object.keys(_pl).filter(function(k){ return groups.indexOf(_pl[k].group) !== -1; }).map(chk_pl).filter(Boolean).filter(function(r){ return r.inc.length === 0; }));
  });
  }
  if (!h) h = '<p style="font-size:13px;color:var(--muted);text-align:center;padding:24px 0">No options found for these categories.</p>';
  rec_wiz_set(h, '<button class="btn bg bs" style="flex:1" onclick="rec_step2()">&#x25C4; Back</button><button class="btn bp" style="flex:1" onclick="close_rec_wizard()">Done &#x2713;</button>');
}

// ===== AUTH & SYNC =====

function set_db_status(state) {
  var dot = document.getElementById('db_dot');
  var lbl = document.getElementById('db_lbl');
  if (!dot || !lbl) return;
  dot.className = 'db-dot ' + state;
  if      (state === 'live')       { lbl.textContent = 'Live'; }
  else if (state === 'offline')    { lbl.textContent = 'Offline'; }
  else                             { lbl.textContent = 'Connecting'; }
}

function set_sync_ind(state) {
  var el = document.getElementById('sync_ind');
  if (!el) return;
  if      (state === 'saving') { el.textContent = '○ Saving…'; }
  else if (state === 'saved')  { el.textContent = '✓ Saved'; }
  else if (state === 'error')  { el.textContent = '⚠ Sync failed'; }
  else                         { el.textContent = ''; }
}

async function do_sync() {
  var token = localStorage.getItem('aq_token');
  if (!token || !_aq) { set_sync_ind(''); return; }
  try {
    var res = await fetch('/api/data', {
      method: 'PUT',
      headers: {'Content-Type':'application/json', 'Authorization':'Bearer ' + token},
      body: JSON.stringify({data: _aq, pref: get_pref()}),
      keepalive: true
    });
    var body = await res.json();
    if (res.status === 401) { do_logout(); return; }
    if (res.ok) {
      localStorage.setItem('aq_local_backup', JSON.stringify(_aq));
      set_db_status('live');
    } else {
      set_db_status('offline');
    }
    set_sync_ind(res.ok ? 'saved' : 'error');
  } catch(e) { set_sync_ind('error'); set_db_status('offline'); }
}

async function load_user_data() {
  var token = localStorage.getItem('aq_token');
  if (!token) { show_auth_screen(); return false; }
  try {
    var res = await fetch('/api/data', {headers: {'Authorization': 'Bearer ' + token}, cache: 'no-store'});
    if (res.status === 401) { show_auth_screen(); return false; }
    var json = await res.json();
    if (json.error) {
      alert('Failed to load your data from server: ' + json.error);
      return false;
    }
    if (!json.data) {
      alert('Server returned empty data. Please contact support or try again.');
      return false;
    }
    _aq = json.data;
    // D1 replicas can lag behind writes; if the server returned empty tanks
    // but we have a recent local backup with data, use the backup and re-sync
    var local_str = localStorage.getItem('aq_local_backup');
    if (local_str && (!_aq.tanks || _aq.tanks.length === 0)) {
      try {
        var local = JSON.parse(local_str);
        if (local && Array.isArray(local.tanks) && local.tanks.length > 0) {
          _aq = local;
          setTimeout(do_sync, 300);
        }
      } catch(e) {}
    }
    set_db_status('live');
    _last_load = Date.now();
    if (json.pref && json.pref.temp) localStorage.setItem('aq_pref', JSON.stringify(json.pref));
    return true;
  } catch(e) { set_db_status('offline'); show_auth_screen(); return false; }
}

// ===== ONBOARDING =====
function show_onboarding() {
  var wiz = document.getElementById('onb_wiz'); if (!wiz) { init(); return; }
  wiz.style.display = 'flex'; onb_step(0);
}
function onb_step(step) {
  var body = document.getElementById('onb_body');
  var foot = document.getElementById('onb_foot');
  if (!body || !foot) return;
  if (step === 0) {
    body.innerHTML = '<div style="text-align:center;padding:32px 0 16px">' +
      '<div style="font-size:72px;margin-bottom:12px">&#x1F420;</div>' +
      '<div style="font-size:24px;font-weight:700;color:var(--deep);margin-bottom:8px">Welcome to AquaTracker</div>' +
      '<div style="font-size:15px;color:var(--muted);max-width:300px;margin:0 auto;line-height:1.5">Your fish tank companion. Let&rsquo;s set up your first tank to get started.</div>' +
      '</div>';
    foot.innerHTML = '<button class="btn bp" style="flex:1;padding:14px" onclick="onb_step(1)">Set Up My Tank</button>' +
      '<button class="btn bg" style="padding:14px;white-space:nowrap" onclick="finish_onboarding()">Skip for now</button>';
  } else if (step === 1) {
    var td = today_str();
    body.innerHTML = '<div style="font-size:11px;color:var(--muted);font-weight:600;text-transform:uppercase;letter-spacing:.5px;margin-bottom:16px">Step 1 of 1</div>' +
      '<div style="font-size:18px;font-weight:700;color:var(--deep);margin-bottom:16px">Tell me about your tank</div>' +
      '<form id="onb_form" onsubmit="onb_submit(event)">' +
      fg('Tank Name', '<input type="text" name="name" placeholder="e.g. Living Room 20G" required>') +
      fg('Tank Type', '<select name="tank_type" style="width:100%"><option value="fresh">Freshwater</option><option value="salt">Saltwater (FOWLR)</option><option value="reef">Reef Tank</option></select>') +
      '<div class="frow">' + vol_flds('', '') + '</div>' +
      fg('Date you set it up', '<input type="date" name="setup" value="' + td + '" required>') +
      '<button type="submit" class="btn bp" style="width:100%;padding:14px;margin-top:8px">Create My Tank</button>' +
      '</form>';
    foot.innerHTML = '<button class="btn bg" style="padding:12px;flex:1;white-space:nowrap" onclick="finish_onboarding()">Skip for now</button>';
  } else if (step === 2) {
    body.innerHTML = '<div style="text-align:center;padding:24px 0 8px">' +
      '<div style="font-size:56px;margin-bottom:12px">&#x2705;</div>' +
      '<div style="font-size:20px;font-weight:700;color:var(--deep);margin-bottom:8px">Your tank is ready!</div>' +
      '<div style="font-size:14px;color:var(--muted);margin-bottom:24px;line-height:1.5">Here&rsquo;s what to do next:</div>' +
      '</div>' +
      '<div style="display:flex;flex-direction:column;gap:10px">' +
      '<button class="btn bg" onclick="finish_onboarding();switch_tab(\\'wlog\\')" style="display:flex;align-items:center;gap:12px;padding:14px;text-align:left">' +
      '<span style="font-size:28px">&#x1F4CA;</span><div><div style="font-weight:600;font-size:14px">Log Water Parameters</div><div style="font-size:12px;color:var(--muted)">Test your water and log the results</div></div></button>' +
      '<button class="btn bg" onclick="finish_onboarding();switch_tab(\\'life\\')" style="display:flex;align-items:center;gap:12px;padding:14px;text-align:left">' +
      '<span style="font-size:28px">&#x1F41F;</span><div><div style="font-weight:600;font-size:14px">Add Livestock</div><div style="font-size:12px;color:var(--muted)">Add fish, plants, and equipment</div></div></button>' +
      '<button class="btn bg" onclick="finish_onboarding();switch_tab(\\'recs\\')" style="display:flex;align-items:center;gap:12px;padding:14px;text-align:left">' +
      '<span style="font-size:28px">&#x1F4A1;</span><div><div style="font-weight:600;font-size:14px">Explore Recommendations</div><div style="font-size:12px;color:var(--muted)">Discover compatible species for your tank</div></div></button>' +
      '</div>';
    foot.innerHTML = '<button class="btn bp" style="flex:1;padding:14px" onclick="finish_onboarding()">Go to Dashboard</button>';
  }
}
function onb_submit(e) {
  e.preventDefault(); var f = e.target;
  var lit = parseFloat(f.lit.value) || 0;
  var gal = parseFloat(f.gal.value) || 0;
  if (get_pref().vol === 'L' && lit) gal = lit / 3.78541;
  var type_val = f.tank_type.value;
  var t_type = type_val === 'reef' ? 'salt' : type_val;
  var t_sub  = type_val === 'reef' ? 'reef' : 'fowlr';
  add_tank(f.name.value, gal, f.setup.value, '', null, null, null, null, null, t_type, t_sub);
  onb_step(2);
}
function finish_onboarding() {
  var d = ld(); if (!d.flags) d.flags = {};
  d.flags.onboarding_done = true; sv(d);
  var wiz = document.getElementById('onb_wiz');
  if (wiz) wiz.style.display = 'none';
  init();
}

async function startup() {
  await load_ref_data();
  var token = localStorage.getItem('aq_token');
  if (!token) { show_auth_screen(); return; }
  var ok = await load_user_data();
  if (!ok) return;
  hide_auth_screen();
  await post_auth_init();
}

async function post_auth_init() {
  var p = get_pref();
  if (p.tz_offset == null) { p.tz_offset = new Date().getTimezoneOffset(); sv_pref(p); }
  // Migrate existing ferts that predate auto-task creation
  var _md = ld(), _changed = false;
  (_md.ferts||[]).forEach(function(f) {
    if (f.automated) {
      // automated ferts are tracked via reservoirs — remove any stale schedule task
      if (f.task_id && (_md.tasks||[]).some(function(t){ return t.id === f.task_id; })) {
        _md.tasks = _md.tasks.filter(function(t){ return t.id !== f.task_id; });
        f.task_id = null;
        _changed = true;
      }
      return;
    }
    var task_exists = f.task_id && (_md.tasks||[]).some(function(t){ return t.id === f.task_id; });
    if (!task_exists) {
      var task_name = 'Dose ' + f.name + (f.dose_ml ? ' — ' + f.dose_ml + ' ml' : '');
      if (!_md.tasks) _md.tasks = [];
      var new_id = gid();
      var nd = f.dow && f.dow.length ? next_due_dow(today_str(), f.dow) : next_due(today_str(), 7);
      _md.tasks.push({id:new_id, tank_id:f.tank_id, type:'Fertilizer', name:task_name, freq:7, dow:f.dow||null, last_done:today_str(), next_due:nd, notes:'Fertilizer dose', notify:'on_day', notify_min:480});
      f.task_id = new_id;
      _changed = true;
    }
  });
  // Remove orphaned Fertilizer tasks where the linked fert no longer exists
  var _linked_ids = {};
  (_md.ferts||[]).forEach(function(f){ if (f.task_id) _linked_ids[f.task_id] = true; });
  var _before_len = (_md.tasks||[]).length;
  _md.tasks = (_md.tasks||[]).filter(function(t){ return !(t.type === 'Fertilizer' && !_linked_ids[t.id]); });
  if (_md.tasks.length < _before_len) _changed = true;
  // Remove orphaned reservoirs whose tank was deleted
  var _tank_ids = {};
  (_md.tanks||[]).forEach(function(t){ _tank_ids[t.id] = true; });
  var _res_before = (_md.reservoirs||[]).length;
  _md.reservoirs = (_md.reservoirs||[]).filter(function(r){ return _tank_ids[r.tank_id]; });
  if (_md.reservoirs.length < _res_before) _changed = true;
  if (_changed) sv(_md);
  // One-time migration: recalculate next_due using local timezone (fixes UTC off-by-one on UTC+ devices)
  var _md2 = ld(), _changed2 = false;
  if (!(_md2.flags && _md2.flags.next_due_tz_fixed)) {
    (_md2.tasks || []).forEach(function(t) {
      if (t.last_done) {
        t.next_due = t.dow && t.dow.length ? next_due_dow(t.last_done, t.dow) : next_due(t.last_done, t.freq || 7);
        _changed2 = true;
      }
    });
    if (!_md2.flags) _md2.flags = {};
    _md2.flags.next_due_tz_fixed = true;
    _changed2 = true;
  }
  if (_changed2) sv(_md2);
  // Show onboarding for first-time users with no real tanks
  var _od = ld();
  if (!(_od.tanks||[]).filter(function(t){return !t.preview;}).length && !(_od.flags&&_od.flags.onboarding_done)) {
    show_onboarding(); return;
  }
  init();
  if (new URLSearchParams(location.search).get('tab') === 'maint') {
    switch_tab('maint');
    history.replaceState(null, '', '/');
  }
}

function show_auth_screen() {
  var el = document.getElementById('auth_scr');
  if (el) el.style.display = 'flex';
}

function hide_auth_screen() {
  var el = document.getElementById('auth_scr');
  if (el) el.style.display = 'none';
}

function show_register() {
  document.getElementById('auth_login_form').style.display    = 'none';
  document.getElementById('auth_forgot_form').style.display   = 'none';
  document.getElementById('auth_register_form').style.display = '';
  document.getElementById('auth_sub').textContent = 'Create your account';
}

function show_login_form() {
  document.getElementById('auth_register_form').style.display = 'none';
  document.getElementById('auth_forgot_form').style.display   = 'none';
  document.getElementById('auth_login_form').style.display    = '';
  document.getElementById('auth_sub').textContent = 'Sign in to your account';
}

function show_forgot() {
  document.getElementById('auth_login_form').style.display    = 'none';
  document.getElementById('auth_register_form').style.display = 'none';
  document.getElementById('auth_forgot_form').style.display   = '';
  document.getElementById('auth_fgt_result').innerHTML = '';
  document.getElementById('auth_sub').textContent = 'Password hint';
}

async function do_login() {
  var uname = document.getElementById('auth_uname').value.trim();
  var pass  = document.getElementById('auth_pass').value;
  var btn   = document.getElementById('auth_login_btn');
  var err   = document.getElementById('auth_err');
  err.style.display = 'none';
  if (!uname || !pass) { err.textContent = 'Please enter username and password.'; err.style.display = 'block'; return; }
  btn.textContent = 'Signing in…'; btn.disabled = true;
  try {
    var res  = await fetch('/api/login', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({username:uname, password:pass})});
    var json = await res.json();
    if (!res.ok) { err.textContent = json.error || 'Login failed.'; err.style.display = 'block'; btn.textContent = 'Sign In'; btn.disabled = false; return; }
    localStorage.setItem('aq_token', json.token);
    localStorage.setItem('aq_uname', json.username);
    var ok = await load_user_data();
    if (!ok) { btn.textContent = 'Sign In'; btn.disabled = false; return; }
    hide_auth_screen();
    await post_auth_init();
  } catch(e) { err.textContent = 'Network error. Please try again.'; err.style.display = 'block'; btn.textContent = 'Sign In'; btn.disabled = false; }
}

async function do_register() {
  var uname = document.getElementById('auth_reg_uname').value.trim();
  var pass  = document.getElementById('auth_reg_pass').value;
  var hint  = document.getElementById('auth_reg_hint').value.trim();
  var btn   = document.getElementById('auth_reg_btn');
  var err   = document.getElementById('auth_reg_err');
  err.style.display = 'none';
  if (!uname || !pass) { err.textContent = 'Please enter username and password.'; err.style.display = 'block'; return; }
  btn.textContent = 'Creating account…'; btn.disabled = true;
  try {
    var res  = await fetch('/api/register', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({username:uname, password:pass, hint:hint})});
    var json = await res.json();
    if (!res.ok) { err.textContent = json.error || 'Registration failed.'; err.style.display = 'block'; btn.textContent = 'Create Account'; btn.disabled = false; return; }
    localStorage.setItem('aq_token', json.token);
    localStorage.setItem('aq_uname', json.username);
    var ok = await load_user_data();
    if (!ok) { btn.textContent = 'Create Account'; btn.disabled = false; return; }
    hide_auth_screen();
    await post_auth_init();
  } catch(e) { err.textContent = 'Network error. Please try again.'; err.style.display = 'block'; btn.textContent = 'Create Account'; btn.disabled = false; }
}

async function do_forgot() {
  var uname  = document.getElementById('auth_fgt_uname').value.trim();
  var err_el = document.getElementById('auth_fgt_err');
  var res_el = document.getElementById('auth_fgt_result');
  err_el.style.display = 'none'; res_el.innerHTML = '';
  if (!uname) { err_el.textContent = 'Please enter your username.'; err_el.style.display = 'block'; return; }
  try {
    var res  = await fetch('/api/hint?username=' + encodeURIComponent(uname));
    var json = await res.json();
    res_el.innerHTML = json.hint
      ? '<div style="background:#e8f4fd;border-radius:6px;padding:10px 12px;font-size:13px">Hint: <strong>' + esc(json.hint) + '</strong></div>'
      : '<div style="font-size:12px;color:#6b7a8d">No hint found for that username.</div>';
  } catch(e) { err_el.textContent = 'Network error.'; err_el.style.display = 'block'; }
}

function toggle_prof_menu() {
  document.getElementById('prof_menu').classList.toggle('open');
}

// close profile menu when clicking outside
document.addEventListener('click', function(e) {
  var wrap = document.getElementById('prof_wrap');
  if (wrap && !wrap.contains(e.target)) {
    var menu = document.getElementById('prof_menu');
    if (menu) menu.classList.remove('open');
  }
});

function do_logout() {
  _aq = null;
  _last_load = 0;
  if (_sync_timer) { clearTimeout(_sync_timer); _sync_timer = null; }
  localStorage.removeItem('aq_token');
  localStorage.removeItem('aq_uname');
  show_auth_screen();
  show_login_form();
}

// Flush pending sync immediately when app is backgrounded; reload from D1 when it returns (if stale)
document.addEventListener('visibilitychange', function() {
  if (document.visibilityState === 'hidden') {
    if (_sync_timer && _aq) { clearTimeout(_sync_timer); _sync_timer = null; do_sync(); }
  } else if (document.visibilityState === 'visible') {
    // Reload from D1 if it has been more than 2 minutes since last load — picks up changes from other devices
    if (_aq && (Date.now() - _last_load) > 120000) {
      load_user_data().then(function(ok) { if (ok) render_tab(); });
    }
  }
});
window.addEventListener('DOMContentLoaded', startup);
<\/script>
<button id="diag_fab" onclick="open_diag_wizard()" style="position:fixed;bottom:calc(env(safe-area-inset-bottom) + 216px);left:20px;z-index:910;background:#e85d4a;color:#fff;border:none;border-radius:28px;padding:0 18px;height:52px;font-size:13px;font-weight:700;box-shadow:0 4px 16px rgba(0,0,0,.25);cursor:pointer;display:none;align-items:center;gap:8px;white-space:nowrap">&#x1F52C; Diagnose</button>
<div id="diag_wiz" style="display:none;position:fixed;top:0;left:0;bottom:0;width:100%;max-width:400px;background:#fff;box-shadow:4px 0 32px rgba(0,0,0,.18);z-index:920;flex-direction:column">
  <div style="background:#c0392b;color:#fff;padding:14px 16px;padding-top:calc(env(safe-area-inset-top) + 14px);display:flex;align-items:center;justify-content:space-between;flex-shrink:0">
    <div style="font-size:15px;font-weight:700">&#x1F52C; Diagnose</div>
    <button onclick="close_diag_wizard()" style="background:rgba(255,255,255,.2);border:none;color:#fff;font-size:20px;line-height:1;cursor:pointer;padding:8px 12px;border-radius:6px;touch-action:manipulation">&#x2715;</button>
  </div>
  <div id="diag_wiz_body" style="flex:1;overflow-y:auto;padding:16px"></div>
  <div id="diag_wiz_foot" style="padding:12px 16px;border-top:1px solid #eee;display:flex;gap:8px;flex-shrink:0"></div>
</div>
<button id="rec_fab" onclick="open_rec_wizard()" style="position:fixed;bottom:calc(env(safe-area-inset-bottom) + 152px);left:20px;z-index:910;background:#4db8d4;color:#fff;border:none;border-radius:28px;padding:0 18px;height:52px;font-size:13px;font-weight:700;box-shadow:0 4px 16px rgba(0,0,0,.25);cursor:pointer;display:none;align-items:center;gap:8px;white-space:nowrap">&#x1F4AC; What can I add?</button>
<div id="rec_wiz" style="display:none;position:fixed;top:0;left:0;bottom:0;width:100%;max-width:400px;background:#fff;box-shadow:4px 0 32px rgba(0,0,0,.18);z-index:920;flex-direction:column">
  <div style="background:var(--deep);color:#fff;padding:14px 16px;padding-top:calc(env(safe-area-inset-top) + 14px);display:flex;align-items:center;justify-content:space-between;flex-shrink:0">
    <div style="font-size:15px;font-weight:700">&#x1F4AC; What can I add?</div>
    <button onclick="close_rec_wizard()" style="background:rgba(255,255,255,.2);border:none;color:#fff;font-size:20px;line-height:1;cursor:pointer;padding:8px 12px;border-radius:6px;touch-action:manipulation">&#x2715;</button>
  </div>
  <div id="rec_wiz_body" style="flex:1;overflow-y:auto;padding:16px"></div>
  <div id="rec_wiz_foot" style="padding:12px 16px;border-top:1px solid #eee;display:flex;gap:8px;flex-shrink:0"></div>
</div>
<div id="onb_wiz" style="display:none;position:fixed;inset:0;background:#f8fafc;z-index:980;flex-direction:column;overflow-y:auto">
  <div id="onb_body" style="flex:1;padding:24px 20px;max-width:420px;margin:0 auto;width:100%;box-sizing:border-box"></div>
  <div id="onb_foot" style="padding:12px 16px;border-top:1px solid #eee;display:flex;gap:8px;max-width:420px;margin:0 auto;width:100%;box-sizing:border-box"></div>
</div>
<button id="fab_toggle" onclick="tog_fabs()" style="position:fixed;bottom:calc(env(safe-area-inset-bottom) + 24px);left:20px;z-index:920;background:#1a6898;color:#fff;border:none;border-radius:50%;width:52px;height:52px;font-size:20px;font-weight:700;box-shadow:0 4px 16px rgba(0,0,0,.25);cursor:pointer;display:flex;align-items:center;justify-content:center;line-height:1">&#x2630;</button>
<button id="sos_fab" onclick="open_sos()" style="position:fixed;bottom:calc(env(safe-area-inset-bottom) + 88px);left:20px;z-index:910;background:#e05252;color:#fff;border:none;border-radius:28px;padding:0 18px;height:52px;font-size:13px;font-weight:700;box-shadow:0 4px 16px rgba(0,0,0,.25);cursor:pointer;display:none;align-items:center;gap:8px">&#x26A0; Help</button>
<div id="sos_wiz" style="display:none;position:fixed;top:0;left:0;bottom:0;width:100%;max-width:400px;background:#fff;box-shadow:4px 0 32px rgba(0,0,0,.18);z-index:920;flex-direction:column">
  <div style="background:#c0392b;color:#fff;padding:14px 16px;padding-top:calc(env(safe-area-inset-top) + 14px);display:flex;align-items:center;justify-content:space-between;flex-shrink:0">
    <div style="font-size:15px;font-weight:700">&#x26A0; Emergency Help</div>
    <button onclick="close_sos()" style="background:rgba(255,255,255,.2);border:none;color:#fff;font-size:20px;line-height:1;cursor:pointer;padding:8px 12px;border-radius:6px;touch-action:manipulation">&#x2715;</button>
  </div>
  <div id="sos_wiz_body" style="flex:1;overflow-y:auto;padding:16px"></div>
  <div id="sos_wiz_foot" style="padding:12px 16px;border-top:1px solid #eee;display:flex;gap:8px;flex-shrink:0"></div>
</div>
<div id="auth_scr" style="display:flex;position:fixed;inset:0;z-index:9999;background:linear-gradient(135deg,#0a2342 0%,#1a6898 100%);align-items:center;justify-content:center;padding:16px">
  <div style="background:#fff;border-radius:16px;padding:32px 28px;width:100%;max-width:380px;box-shadow:0 16px 48px rgba(0,0,0,.3)">
    <div style="text-align:center;margin-bottom:20px">
      <div style="font-size:48px">&#x1F420;</div>
      <div style="font-size:22px;font-weight:700;color:#0a2342;margin-top:6px">AquaTracker</div>
      <div id="auth_sub" style="font-size:13px;color:#6b7a8d;margin-top:4px">Sign in to your account</div>
    </div>

    <div id="auth_login_form">
      <div style="margin-bottom:12px">
        <label style="font-size:12px;font-weight:600;color:#0a2342;display:block;margin-bottom:4px">Username</label>
        <input id="auth_uname" type="text" autocomplete="username" placeholder="Your username" style="width:100%;padding:10px 12px;border:1.5px solid #d0dae4;border-radius:8px;font-size:14px;box-sizing:border-box">
      </div>
      <div style="margin-bottom:16px">
        <label style="font-size:12px;font-weight:600;color:#0a2342;display:block;margin-bottom:4px">Password</label>
        <input id="auth_pass" type="password" autocomplete="current-password" placeholder="Your password" style="width:100%;padding:10px 12px;border:1.5px solid #d0dae4;border-radius:8px;font-size:14px;box-sizing:border-box" onkeydown="if(event.key==='Enter')do_login()">
      </div>
      <div id="auth_err" style="display:none;background:#fde0e0;color:#a01818;border-radius:6px;padding:8px 12px;font-size:12px;font-weight:600;margin-bottom:12px"></div>
      <button id="auth_login_btn" onclick="do_login()" style="width:100%;padding:12px;background:#1a6898;color:#fff;border:none;border-radius:8px;font-size:15px;font-weight:700;cursor:pointer;margin-bottom:12px">Sign In</button>
      <div style="text-align:center;font-size:12px;color:#6b7a8d">
        <a href="#" onclick="show_forgot();return false" style="color:#1a6898;text-decoration:none">Forgot password?</a>
        &nbsp;&middot;&nbsp;
        <a href="#" onclick="show_register();return false" style="color:#1a6898;text-decoration:none">Create account</a>
      </div>
    </div>

    <div id="auth_register_form" style="display:none">
      <div style="margin-bottom:12px">
        <label style="font-size:12px;font-weight:600;color:#0a2342;display:block;margin-bottom:4px">Username</label>
        <input id="auth_reg_uname" type="text" autocomplete="username" placeholder="Letters, numbers, underscores" style="width:100%;padding:10px 12px;border:1.5px solid #d0dae4;border-radius:8px;font-size:14px;box-sizing:border-box">
      </div>
      <div style="margin-bottom:12px">
        <label style="font-size:12px;font-weight:600;color:#0a2342;display:block;margin-bottom:4px">Password</label>
        <input id="auth_reg_pass" type="password" autocomplete="new-password" placeholder="At least 6 characters" style="width:100%;padding:10px 12px;border:1.5px solid #d0dae4;border-radius:8px;font-size:14px;box-sizing:border-box">
      </div>
      <div style="margin-bottom:16px">
        <label style="font-size:12px;font-weight:600;color:#0a2342;display:block;margin-bottom:4px">Password hint <span style="font-weight:400;color:#8a9ab0">(optional)</span></label>
        <input id="auth_reg_hint" type="text" autocomplete="off" placeholder="A reminder hint — not the password itself" style="width:100%;padding:10px 12px;border:1.5px solid #d0dae4;border-radius:8px;font-size:14px;box-sizing:border-box">
      </div>
      <div id="auth_reg_err" style="display:none;background:#fde0e0;color:#a01818;border-radius:6px;padding:8px 12px;font-size:12px;font-weight:600;margin-bottom:12px"></div>
      <button id="auth_reg_btn" onclick="do_register()" style="width:100%;padding:12px;background:#1a6898;color:#fff;border:none;border-radius:8px;font-size:15px;font-weight:700;cursor:pointer;margin-bottom:12px">Create Account</button>
      <div style="text-align:center;font-size:12px;color:#6b7a8d">
        <a href="#" onclick="show_login_form();return false" style="color:#1a6898;text-decoration:none">&#x2190; Back to sign in</a>
      </div>
    </div>

    <div id="auth_forgot_form" style="display:none">
      <div style="margin-bottom:12px">
        <label style="font-size:12px;font-weight:600;color:#0a2342;display:block;margin-bottom:4px">Username</label>
        <input id="auth_fgt_uname" type="text" placeholder="Enter your username" style="width:100%;padding:10px 12px;border:1.5px solid #d0dae4;border-radius:8px;font-size:14px;box-sizing:border-box">
      </div>
      <div id="auth_fgt_err" style="display:none;background:#fde0e0;color:#a01818;border-radius:6px;padding:8px 12px;font-size:12px;font-weight:600;margin-bottom:12px"></div>
      <div id="auth_fgt_result" style="margin-bottom:12px"></div>
      <button onclick="do_forgot()" style="width:100%;padding:12px;background:#1a6898;color:#fff;border:none;border-radius:8px;font-size:15px;font-weight:700;cursor:pointer;margin-bottom:12px">Show My Hint</button>
      <div style="text-align:center;font-size:12px;color:#6b7a8d">
        <a href="#" onclick="show_login_form();return false" style="color:#1a6898;text-decoration:none">&#x2190; Back to sign in</a>
      </div>
    </div>
  </div>
</div>
</body>
</html>`;
