#!/usr/bin/env python3
"""Genera el sitio estático cifrado de Success Skills (para GitHub Pages).

Uso:
  SS_PASS='...' python3 build_site.py APP.html ASSETS [--out DIR] [--keys keys.json]

  APP.html  HTML completo de la app tal como está publicada en el artifact.
  ASSETS    carpeta con un archivo por id (<id> o <id>.<ext>), un JSON {id: ruta}, o "-"
          para reutilizar solo los ya cifrados en out/m/.

El usuario es fijo. La contraseña llega solo por la variable SS_PASS.
Reutiliza salt y clave K de keys.json (que nunca va dentro de out/).
Solo depende de la librería `cryptography`.
"""
import argparse, base64, hashlib, hmac, json, os, re, shutil, sys

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
except ImportError:
    sys.exit("Falta 'cryptography': pip install cryptography --break-system-packages")

USUARIO = "educacioncolombiasas@gmail.com"
ITER = 310000
DOMINIO = "successskills.bachilleratodesdecasa.org"
AQUI = os.path.dirname(os.path.abspath(__file__))
B64 = lambda b: base64.b64encode(b).decode()


# ---------- cripto ----------
def derivar(usuario, clave, salt):
    """PBKDF2-SHA256 sobre usuario.trim().toLowerCase() + ':' + contraseña."""
    msg = (usuario.strip().lower() + ":" + clave).encode()
    return PBKDF2HMAC(hashes.SHA256(), 32, salt, ITER).derive(msg)


def cifrar(k, datos, etiqueta):
    """AES-GCM con iv de 12 bytes al inicio. El iv sale de HMAC(K, contenido):
    mismo contenido da el mismo archivo (git no ve cambios falsos) y
    contenido distinto nunca repite iv."""
    iv = hmac.new(k, etiqueta + b"\0" + hashlib.sha256(datos).digest(), hashlib.sha256).digest()[:12]
    return iv + AESGCM(k).encrypt(iv, datos, None)


def cargar_claves(ruta, out=None, clave=None):
    """Lee salt y K de keys.json; si no existe, los recupera del index.html
    ya publicado (con la contraseña); si tampoco hay, los crea."""
    if not os.path.exists(ruta) and out and clave:
        idx = os.path.join(out, "index.html")
        if os.path.exists(idx):
            t = open(idx, encoding="utf-8").read()
            m = re.search(r"const SALT='([^']+)',WK='([^']+)'", t)
            if m:
                salt, w = base64.b64decode(m.group(1)), base64.b64decode(m.group(2))
                dk = derivar(USUARIO, clave, salt)
                k = AESGCM(dk).decrypt(w[:12], w[12:], None)
                return salt, k
    if os.path.exists(ruta):
        d = json.load(open(ruta))
        return base64.b64decode(d["salt"]), base64.b64decode(d["k"])
    salt, k = os.urandom(16), AESGCM.generate_key(256)
    with open(ruta, "w") as f:
        json.dump({"salt": B64(salt), "k": B64(k)}, f)
    os.chmod(ruta, 0o600)
    return salt, k


# ---------- assets ----------
def mapa_assets(fuente):
    """Devuelve {id: ruta} desde un JSON o desde una carpeta."""
    if os.path.isfile(fuente):
        base = os.path.dirname(os.path.abspath(fuente))
        return {i: os.path.join(base, r) for i, r in json.load(open(fuente)).items()}
    m = {}
    for n in os.listdir(fuente):
        i = n.split(".")[0]
        if re.fullmatch(r"[0-9a-f]{32}", i):
            m[i] = os.path.join(fuente, n)
    return m


# ---------- transformación de la app ----------
HELPER = r"""<script>
/* Sitio estático: descifra medios con la clave de la sesión */
(function(){
  const cache=new Map();let kp=null;
  function clave(){
    if(!kp){const b=sessionStorage.getItem('ss_k');if(!b)return Promise.reject(new Error('sin sesión'));
      const r=Uint8Array.from(atob(b),c=>c.charCodeAt(0));
      kp=crypto.subtle.importKey('raw',r,'AES-GCM',false,['decrypt']);}
    return kp;
  }
  function tipo(u){
    if(u[4]===0x66&&u[5]===0x74&&u[6]===0x79&&u[7]===0x70)return 'video/mp4';
    if(u[0]===0xFF&&u[1]===0xD8)return 'image/jpeg';
    if(u[0]===0x89&&u[1]===0x50)return 'image/png';
    if(u[0]===0x47&&u[1]===0x49)return 'image/gif';
    if(u[8]===0x57&&u[9]===0x45)return 'image/webp';
    return 'application/octet-stream';
  }
  window.__media=function(path){
    if(!path)return Promise.resolve('');
    if(!cache.has(path)){
      const p=(async()=>{
        const r=await fetch(path);if(!r.ok)throw new Error('no se pudo cargar '+path);
        const b=new Uint8Array(await r.arrayBuffer());
        const d=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:b.slice(0,12)},await clave(),b.slice(12)));
        return URL.createObjectURL(new Blob([d],{type:tipo(d)}));
      })();
      p.catch(()=>cache.delete(path));cache.set(path,p);
    }
    return cache.get(path);
  };
  /* asigna src/poster a un elemento cuando el medio está listo */
  window.__mediaSet=function(el,attr,path){
    if(!path)return;
    __media(path).then(u=>{
      if(!el.isConnected&&el.tagName!=='IMG')return;
      el[attr]=u;
      if(el.tagName==='VIDEO'&&attr==='src'&&el.autoplay){const p=el.play();if(p&&p.catch)p.catch(()=>{});}
    }).catch(e=>console.warn(e));
  };
  /* resuelve los [data-media] cuando se vuelven visibles */
  function observar(){
    const io='IntersectionObserver' in window?new IntersectionObserver(es=>es.forEach(e=>{
      if(e.isIntersecting){io.unobserve(e.target);__mediaSet(e.target,'src',e.target.dataset.media);}
    }),{rootMargin:'200px'}):null;
    document.querySelectorAll('[data-media]').forEach(el=>io?io.observe(el):__mediaSet(el,'src',el.dataset.media));
  }
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',observar);else observar();
})();
</script>
"""

SALIR = """<button type="button" id="ssSalir" title="Cerrar sesión" onclick="try{sessionStorage.removeItem('ss_k')}catch(e){}location.reload()" style="position:fixed;left:10px;bottom:10px;z-index:9999;font:600 12px Nunito,sans-serif;padding:5px 12px;border-radius:999px;border:1px solid rgba(231,181,88,.55);background:rgba(27,36,56,.72);color:#F8F4EC;cursor:pointer;opacity:.55">Salir</button>
"""

# Cambios puntuales en el visor: [patrón original, reemplazo]. Si un patrón
# desaparece de la app, el script se detiene para que alguien lo revise.
PARCHES = [
    ("vd.poster=btn.dataset.p||'';vd.src=btn.dataset.v;",
     "__mediaSet(vd,'poster',btn.dataset.p);__mediaSet(vd,'src',btn.dataset.v);"),
    ("im.src=btn.dataset.img;", "__mediaSet(im,'src',btn.dataset.img);"),
]


def transformar(html):
    ids = sorted(set(re.findall(r"/_blob/([0-9a-f]{32})", html)))
    # <img src="/_blob/x"> pasa a data-media para cargarlo descifrado
    html = re.sub(r'\bsrc="/_blob/([0-9a-f]{32})"', r'data-media="m/\1.bin"', html)
    html = re.sub(r"/_blob/([0-9a-f]{32})", r"m/\1.bin", html)
    for viejo, nuevo in PARCHES:
        if viejo not in html:
            sys.exit("No encontré el código del visor a parchear: " + viejo)
        html = html.replace(viejo, nuevo)
    if "</head>" not in html or "</body>" not in html:
        sys.exit("La app no tiene </head> o </body>")
    html = html.replace("</head>", HELPER + "</head>", 1)
    i = html.rfind("</body>")
    html = html[:i] + SALIR + html[i:]
    return html, ids


# ---------- página de ingreso ----------
def pagina_ingreso(salt, envuelta):
    return INDEX.replace("__SALT__", B64(salt)).replace("__WK__", B64(envuelta)).replace("__ITER__", str(ITER))


INDEX = r"""<!doctype html>
<html lang="es"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<title>Success Skills · Instituto Suramericano Simón Bolívar</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Baloo+2:wght@700;800&family=Nunito:wght@600;700&family=DM+Mono&display=swap" rel="stylesheet">
<style>
:root{--navy:#26334F;--navy2:#1B2438;--oro:#E7B558;--marfil:#F8F4EC}
*{box-sizing:border-box;margin:0}
html,body{height:100%}
body{min-height:100%;display:grid;place-items:center;padding:24px 16px;font-family:Nunito,sans-serif;color:var(--marfil);
 background:radial-gradient(circle at 12% 15%,rgba(231,181,88,.16),transparent 42%),radial-gradient(circle at 88% 82%,rgba(78,134,188,.2),transparent 48%),linear-gradient(160deg,var(--navy),var(--navy2))}
.card{width:100%;max-width:420px;padding:34px 30px 30px;border-radius:24px;border:1.5px solid rgba(231,181,88,.5);background:linear-gradient(150deg,rgba(231,181,88,.1),rgba(248,244,236,.03))}
.eye{font-family:'DM Mono',monospace;font-size:12px;letter-spacing:.2em;text-transform:uppercase;color:var(--oro);display:flex;align-items:center;gap:9px}
.eye i{width:9px;height:9px;border-radius:50%;background:var(--oro)}
h1{font-family:'Baloo 2',sans-serif;font-weight:800;font-size:40px;line-height:1;margin:10px 0 4px}
h1 span{color:var(--oro)}
.sub{color:rgba(248,244,236,.65);font-weight:600;font-size:15px;margin-bottom:24px}
label{display:block;font-weight:700;font-size:14px;margin:14px 0 6px}
input{width:100%;padding:12px 14px;border-radius:12px;border:1.5px solid rgba(248,244,236,.25);background:rgba(27,36,56,.6);color:var(--marfil);font:600 16px Nunito,sans-serif}
input:focus{outline:2px solid var(--oro);outline-offset:1px;border-color:transparent}
button{margin-top:22px;width:100%;padding:13px;border:0;border-radius:999px;background:var(--oro);color:var(--navy2);font:800 17px 'Baloo 2',sans-serif;cursor:pointer}
button:disabled{opacity:.6;cursor:wait}
.err{min-height:1.4em;margin-top:12px;color:#F2A08F;font-weight:700;font-size:14px}
</style></head><body>
<form class="card" id="f" autocomplete="on" hidden>
 <div class="eye"><i></i>Acceso privado</div>
 <h1>Success <span>Skills</span></h1>
 <p class="sub">Success Skills · Instituto Suramericano Simón Bolívar</p>
 <label for="u">Usuario</label><input id="u" type="email" autocomplete="username" placeholder="correo@ejemplo.com" required>
 <label for="p">Contraseña</label><input id="p" type="password" autocomplete="current-password" required>
 <button id="b" type="submit">Entrar</button>
 <p class="err" id="e" role="alert"></p>
</form>
<script>
(function(){
  const SALT='__SALT__',WK='__WK__',ITER=__ITER__,KEY='ss_k';
  const de=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
  const en=b=>{let s='';new Uint8Array(b).forEach(x=>s+=String.fromCharCode(x));return btoa(s);};
  const f=document.getElementById('f'),e=document.getElementById('e'),b=document.getElementById('b');
  async function abrir(kraw){
    const k=await crypto.subtle.importKey('raw',kraw,'AES-GCM',false,['decrypt']);
    const r=await fetch('app.bin',{cache:'no-cache'});if(!r.ok)throw new Error('app');
    const d=new Uint8Array(await r.arrayBuffer());
    const html=new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:d.slice(0,12)},k,d.slice(12)));
    document.open();document.write(html);document.close();
  }
  f.addEventListener('submit',async ev=>{
    ev.preventDefault();e.textContent='';b.disabled=true;
    try{
      const u=document.getElementById('u').value.trim().toLowerCase(),p=document.getElementById('p').value;
      const base=await crypto.subtle.importKey('raw',new TextEncoder().encode(u+':'+p),'PBKDF2',false,['deriveKey']);
      const dk=await crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt:de(SALT),iterations:ITER},base,{name:'AES-GCM',length:256},false,['unwrapKey']);
      const w=de(WK);let k;
      try{k=await crypto.subtle.unwrapKey('raw',w.slice(12),dk,{name:'AES-GCM',iv:w.slice(0,12)},{name:'AES-GCM'},true,['decrypt']);}
      catch(x){e.textContent='Usuario o contraseña incorrectos';b.disabled=false;return;}
      const kraw=await crypto.subtle.exportKey('raw',k);
      try{sessionStorage.setItem(KEY,en(kraw));}catch(x){}
      await abrir(kraw);
    }catch(x){e.textContent='No se pudo abrir la app. Revisa tu conexión e intenta de nuevo.';b.disabled=false;}
  });
  /* si la pestaña ya tiene sesión, entra directo */
  let g=null;try{g=sessionStorage.getItem(KEY);}catch(x){}
  if(g)abrir(de(g)).catch(()=>{try{sessionStorage.removeItem(KEY);}catch(x){}f.hidden=false;});
  else f.hidden=false;
})();
</script>
</body></html>
"""


def main():
    ap = argparse.ArgumentParser(description="Genera out/ con la app cifrada")
    ap.add_argument("app")
    ap.add_argument("assets")
    ap.add_argument("--out", default=os.path.join(AQUI, "out"))
    ap.add_argument("--keys", default=os.path.join(AQUI, "keys.json"))
    a = ap.parse_args()

    clave = os.environ.get("SS_PASS")
    if not clave:
        sys.exit("Define la contraseña en la variable SS_PASS")
    out, keys = os.path.abspath(a.out), os.path.abspath(a.keys)
    if os.path.commonpath([out, keys]) == out:
        sys.exit("keys.json no puede quedar dentro de out/")

    salt, k = cargar_claves(keys, out, clave)
    html, ids = transformar(open(a.app, encoding="utf-8").read())
    mapa = mapa_assets(a.assets) if a.assets != "-" else {}
    # assets ya cifrados en out/m/ se reutilizan tal cual
    previos = {}
    for i in ids:
        b = os.path.join(out, "m", i + ".bin")
        if (i not in mapa or not os.path.isfile(mapa[i])) and os.path.isfile(b):
            previos[i] = open(b, "rb").read()
    faltan = [i for i in ids if i not in previos and (i not in mapa or not os.path.isfile(mapa[i]))]
    if faltan:
        sys.exit("Faltan assets (descárgalos con Artifact read path:<id>): " + ", ".join(faltan))

    # out/ se regenera completo; se conserva .git si lo hay
    os.makedirs(out, exist_ok=True)
    for n in os.listdir(out):
        if n in (".git", "herramientas", "m"):
            continue
        p = os.path.join(out, n)
        shutil.rmtree(p) if os.path.isdir(p) and not os.path.islink(p) else os.remove(p)
    # m/ se limpia aparte: se quitan solo los assets que ya no usa la app
    os.makedirs(os.path.join(out, "m"), exist_ok=True)
    for n in os.listdir(os.path.join(out, "m")):
        if n[:-4] not in ids:
            os.remove(os.path.join(out, "m", n))

    dk = derivar(USUARIO, clave, salt)
    iv = hmac.new(k, b"wrap\0" + salt + dk, hashlib.sha256).digest()[:12]
    envuelta = iv + AESGCM(dk).encrypt(iv, k, None)

    with open(os.path.join(out, "index.html"), "w", encoding="utf-8") as f:
        f.write(pagina_ingreso(salt, envuelta))
    with open(os.path.join(out, "app.bin"), "wb") as f:
        f.write(cifrar(k, html.encode("utf-8"), b"app"))
    for i in ids:
        with open(os.path.join(out, "m", i + ".bin"), "wb") as f:
            if i in previos:
                f.write(previos[i])
            else:
                with open(mapa[i], "rb") as src:
                    f.write(cifrar(k, src.read(), i.encode()))
    with open(os.path.join(out, "CNAME"), "w") as f:
        f.write(DOMINIO + "\n")
    open(os.path.join(out, ".nojekyll"), "w").close()
    with open(os.path.join(out, "robots.txt"), "w") as f:
        f.write("User-agent: *\nDisallow: /\n")

    total = sum(os.path.getsize(os.path.join(r, n)) for r, _, fs in os.walk(out) if ".git" not in r for n in fs)
    print(f"Listo: {out} · {len(ids)} assets · {total/1e6:.1f} MB")


if __name__ == "__main__":
    main()
