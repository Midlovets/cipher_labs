import base64

from flask import Flask, jsonify, render_template_string, request

import lab_example
import signlib as sl

app = Flask(__name__)

ALGOS = {
    "rsa": {"generate": sl.rsa_generate, "sign": sl.rsa_sign, "verify": sl.rsa_verify},
    "dsa": {"generate": sl.dsa_generate, "sign": sl.dsa_sign, "verify": sl.dsa_verify},
}


def hexdump(data: bytes) -> str:
    return "-".join(f"{b:02X}" for b in data)


@app.post("/api/<algo>/generate")
def generate(algo):
    priv, pub = ALGOS[algo]["generate"](1024)
    return jsonify(private=priv, public=pub)


@app.post("/api/<algo>/sign")
def sign(algo):
    d = request.get_json()
    try:
        message = d["message"].encode("utf-8")
        sig = ALGOS[algo]["sign"](d["private"], message)
    except Exception as e:
        return jsonify(error=f"Помилка підписування: {e}"), 400
    return jsonify(
        message_hex=hexdump(message),
        digest_hex=hexdump(sl.digest(message)),
        signature_hex=sig.hex().upper(),
        signature_b64=base64.b64encode(sig).decode(),
    )


@app.post("/api/<algo>/verify")
def verify(algo):
    d = request.get_json()
    try:
        message = d["message"].encode("utf-8")
        sig = sl.parse_signature(d["signature"])
        ok = ALGOS[algo]["verify"](d["public"], message, sig)
    except Exception as e:
        return jsonify(error=f"Помилка перевірки: {e}"), 400
    return jsonify(
        ok=ok,
        digest_hex=hexdump(sl.digest(message)),
    )


@app.get("/api/example")
def example():
    pub = sl.rsa_public_xml(sl.rsa_load_private(lab_example.PRIVATE_XML).public_key())
    return jsonify(
        message=lab_example.MESSAGE,
        private=lab_example.PRIVATE_XML,
        public=pub,
        signature_hex=lab_example.SIGNATURE_HEX,
        signature_b64=lab_example.SIGNATURE_B64,
    )


@app.get("/")
def index():
    return render_template_string(PAGE)


PAGE = r"""<!doctype html>
<html lang="uk">
<head>
<meta charset="utf-8">
<title>ЕЦП RSA / DSA — Лабораторна № 8</title>
<style>
  :root { --bg:#f4f5f7; --card:#fff; --line:#d5d9e0; --ink:#1b2430; --mute:#5b6676;
          --accent:#1f5fbf; --ok:#1c7c3c; --bad:#b3261e; }
  * { box-sizing:border-box; }
  body { margin:0; font:14px/1.45 system-ui,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--ink); }
  header { background:#1b2a41; color:#fff; padding:14px 24px; }
  header h1 { margin:0; font-size:18px; font-weight:600; }
  header p { margin:2px 0 0; color:#b9c4d6; font-size:12.5px; }
  .tabs { display:flex; gap:4px; padding:12px 24px 0; }
  .tab { border:1px solid var(--line); border-bottom:none; background:#e9ecf1; padding:8px 18px;
         border-radius:8px 8px 0 0; cursor:pointer; font-weight:600; color:var(--mute); }
  .tab.active { background:var(--card); color:var(--ink); }
  main { background:var(--card); margin:0 24px 24px; border:1px solid var(--line); padding:18px;
         display:grid; grid-template-columns:1fr 1fr; gap:18px; }
  section { border:1px solid var(--line); border-radius:8px; padding:14px; }
  section.wide { grid-column:1 / -1; }
  h2 { margin:0 0 10px; font-size:14px; }
  label { display:block; font-size:12px; color:var(--mute); margin:8px 0 3px; }
  textarea, input[type=text] { width:100%; border:1px solid var(--line); border-radius:6px; padding:7px 9px;
        font:12.5px/1.4 ui-monospace,Consolas,monospace; background:#fbfcfd; color:var(--ink); }
  textarea { resize:vertical; min-height:64px; }
  .row { display:flex; gap:8px; flex-wrap:wrap; margin-top:10px; align-items:center; }
  button { border:1px solid var(--accent); background:var(--accent); color:#fff; padding:7px 14px;
           border-radius:6px; font-weight:600; cursor:pointer; }
  button.ghost { background:#fff; color:var(--accent); }
  .verdict { margin-top:10px; padding:9px 12px; border-radius:6px; font-weight:600; display:none; }
  .verdict.ok { display:block; background:#e6f4ea; color:var(--ok); border:1px solid #b7dfc3; }
  .verdict.bad { display:block; background:#fdeceb; color:var(--bad); border:1px solid #f1bdb9; }
  .note { color:var(--mute); font-size:12px; }
  .overlay { position:fixed; inset:0; background:rgba(20,28,40,.45); display:none; align-items:center; justify-content:center; }
  .overlay.show { display:flex; }
  .dialog { background:#fff; width:640px; max-width:92vw; border-radius:10px; padding:18px; box-shadow:0 12px 40px rgba(0,0,0,.3); }
  .dialog h3 { margin:0 0 4px; }
</style>
</head>
<body>
<header>
  <h1>Електронно-цифровий підпис RSA / DSA</h1>
  <p>Лабораторна № 8 · геш SHA-1 · ключі у форматі XML (як у .NET)</p>
</header>

<div class="tabs">
  <div class="tab active" data-algo="rsa">RSA</div>
  <div class="tab" data-algo="dsa">DSA (додаткове завдання)</div>
</div>

<main>
  <section>
    <h2>1. Генерація ключів</h2>
    <div class="note">Пара «відкритий – закритий» ключ, 1024 біти.</div>
    <div class="row">
      <button id="gen">Згенерувати пару ключів</button>
      <button id="showPub" class="ghost">Відкритий ключ…</button>
      <button id="example" class="ghost">Приклад з методички</button>
    </div>
    <label>Закритий ключ (XML) — відомий лише відправнику</label>
    <textarea id="priv" rows="8" spellcheck="false"></textarea>
  </section>

  <section>
    <h2>2. Підписування повідомлення</h2>
    <label>Повідомлення</label>
    <textarea id="msg" rows="2" spellcheck="false">Hello world!</textarea>
    <div class="row"><button id="sign">Підписати</button></div>
    <label>Дайджест SHA-1</label>
    <input type="text" id="digest" readonly>
    <label>Цифровий підпис (HEX)</label>
    <textarea id="sigHex" rows="4" readonly></textarea>
    <label>Цифровий підпис (Base64)</label>
    <textarea id="sigB64" rows="2" readonly></textarea>
  </section>

  <section class="wide">
    <h2>3. Перевірка підпису</h2>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:14px">
      <div>
        <label>Отримане повідомлення</label>
        <textarea id="vmsg" rows="2" spellcheck="false"></textarea>
        <label>Підпис (HEX або Base64)</label>
        <textarea id="vsig" rows="4" spellcheck="false"></textarea>
      </div>
      <div>
        <label>Відкритий ключ відправника (XML)</label>
        <textarea id="vpub" rows="6" spellcheck="false"></textarea>
      </div>
    </div>
    <div class="row">
      <button id="verify">Перевірити підпис</button>
      <button id="copy" class="ghost">Взяти повідомлення, підпис і ключ зі 2-го блоку</button>
    </div>
    <div id="verdict" class="verdict"></div>
  </section>
</main>

<div id="overlay" class="overlay">
  <div class="dialog">
    <h3>Відкритий ключ</h3>
    <div class="note">Передається іншій стороні для перевірки підпису.</div>
    <textarea id="pubDlg" rows="7" readonly spellcheck="false" style="margin-top:10px"></textarea>
    <div class="row" style="justify-content:flex-end">
      <button id="pubCopy" class="ghost">Скопіювати</button>
      <button id="pubClose">Закрити</button>
    </div>
  </div>
</div>

<script>
const $ = id => document.getElementById(id);
let algo = 'rsa', pubKey = '';

async function api(path, body) {
  const r = await fetch(`/api/${path}`, {method: body ? 'POST' : 'GET',
    headers: {'Content-Type':'application/json'}, body: body ? JSON.stringify(body) : undefined});
  const j = await r.json();
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}
function verdict(ok, text) { const v = $('verdict'); v.className = 'verdict ' + (ok ? 'ok' : 'bad'); v.textContent = text; }
function resetAll() {
  ['priv','digest','sigHex','sigB64','vmsg','vsig','vpub'].forEach(i => $(i).value = '');
  $('verdict').className = 'verdict'; pubKey = '';
}

document.querySelectorAll('.tab').forEach(t => t.onclick = () => {
  document.querySelectorAll('.tab').forEach(x => x.classList.remove('active'));
  t.classList.add('active'); algo = t.dataset.algo; resetAll();
});

$('gen').onclick = async () => {
  const k = await api(`${algo}/generate`, {});
  $('priv').value = k.private; pubKey = k.public; $('vpub').value = k.public;
  $('pubDlg').value = k.public; $('overlay').classList.add('show');
};
$('showPub').onclick = () => { $('pubDlg').value = pubKey || '(ключі ще не згенеровано)'; $('overlay').classList.add('show'); };
$('pubClose').onclick = () => $('overlay').classList.remove('show');
$('pubCopy').onclick = () => navigator.clipboard && navigator.clipboard.writeText($('pubDlg').value);

$('sign').onclick = async () => {
  try {
    const r = await api(`${algo}/sign`, {message: $('msg').value, private: $('priv').value});
    $('digest').value = r.digest_hex; $('sigHex').value = r.signature_hex; $('sigB64').value = r.signature_b64;
  } catch (e) { alert(e.message); }
};
$('copy').onclick = () => { $('vmsg').value = $('msg').value; $('vsig').value = $('sigHex').value; $('vpub').value = pubKey; };
$('verify').onclick = async () => {
  try {
    const r = await api(`${algo}/verify`, {message: $('vmsg').value, signature: $('vsig').value, public: $('vpub').value});
    verdict(r.ok, r.ok ? 'Підпис дійсний: геш збігається з розшифрованим гешем.' : 'Підпис недійсний: повідомлення змінено або ключ не той.');
  } catch (e) { verdict(false, e.message); }
};
$('example').onclick = async () => {
  document.querySelector('.tab[data-algo=rsa]').click();
  const e = await api('example');
  $('priv').value = e.private; pubKey = e.public; $('vpub').value = e.public;
  $('msg').value = e.message; $('vmsg').value = e.message; $('vsig').value = e.signature_hex;
};
</script>
</body>
</html>
"""

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
