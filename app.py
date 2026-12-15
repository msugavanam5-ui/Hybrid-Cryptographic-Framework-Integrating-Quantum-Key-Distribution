from flask import Flask, request, jsonify, render_template_string
import base64
import crypto_core as cc

app = Flask(__name__)
S = {}   # single-user demo state

PAGE = """<!doctype html><meta name=viewport content="width=device-width,initial-scale=1">
<title>Hybrid BB84 + ECDH + AES-EAX</title>
<style>
:root{color-scheme:light dark}
body{font:16px/1.5 Georgia,serif;max-width:44rem;margin:2rem auto;padding:0 1rem}
h1{font-size:1.5rem}h2{font-size:1.1rem;margin-top:2rem;border-bottom:2px solid #2a6f77}
button,input{font:inherit;padding:.4rem .7rem;margin:.2rem 0}
input[type=text]{width:100%;box-sizing:border-box}
pre{white-space:pre-wrap;word-break:break-all;border-left:4px solid #2a6f77;padding-left:.8rem}
</style>
<h1>Hybrid secure transmission model</h1>
<p>BB84 is simulated in software. ECDH, HKDF and AES-EAX are real.</p>
<h2>1. Establish the key</h2>
<label>Channel noise <input id=noise type=number value=0.01 step=0.01 min=0 max=0.2></label><br>
<label><input id=eve type=checkbox> Add an eavesdropper (Eve)</label><br>
<button onclick="go('setup',{noise:+noise.value,eve:eve.checked})">Establish key</button>
<h2>2. Send a message</h2>
<input id=msg type=text value="Hello Bob">
<button onclick="go('send',{message:msg.value})">Send</button>
<button onclick="go('send',{message:msg.value,tamper:true})">Send tampered</button>
<button onclick="go('replay')">Replay last packet</button>
<h2>Result</h2><pre id=out aria-live=polite>Establish a key to begin.</pre>
<script>
async function go(path,body={}){
  out.textContent='Working';
  try{
    const r=await fetch('/'+path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    out.textContent=Object.entries(await r.json()).map(([k,v])=>k+': '+v).join('\\n');
  }catch(e){out.textContent='Request failed. Check that the server is running.'}
}
</script>"""

@app.get("/")
def home():
    return render_template_string(PAGE)

@app.post("/setup")
def setup():
    S.clear()
    d = request.get_json()
    try:
        ka, kb, stats = cc.establish(float(d.get("noise", 0.01)), bool(d.get("eve")))
    except ValueError as e:
        return jsonify(status=str(e))
    S.update(key=ka, rx=cc.Receiver(kb), seq=0, last=None)
    return jsonify(status="Key established", keys_match=ka == kb, **stats)

def deliver(pkt):
    try:
        return jsonify(status="Accepted", bob_reads=S["rx"].open(pkt).decode(),
                       packet=base64.b64encode(pkt).decode())
    except ValueError as e:
        msg = str(e)
        return jsonify(status=msg if "Replay" in msg else "Rejected: authentication failed")

@app.post("/send")
def send():
    if "key" not in S: return jsonify(status="Establish a key first.")
    d = request.get_json()
    S["seq"] += 1
    pkt = cc.encrypt(S["key"], S["seq"], d["message"].encode())
    if d.get("tamper"):
        pkt = pkt[:-1] + bytes([pkt[-1] ^ 1])
    else:
        S["last"] = pkt
    return deliver(pkt)

@app.post("/replay")
def replay():
    if not S.get("last"): return jsonify(status="Send a message first.")
    return deliver(S["last"])

if __name__ == "__main__":
    app.run(debug=False)
