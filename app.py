from flask import Flask, render_template, request
import random, hashlib, base64
from tinyec import registry
from Crypto.Cipher import AES

app = Flask(__name__)

# --- QKD Simulation (fixed 128-bit) ---
def qkd_key_generation(length=128):
    return [random.choice([0, 1]) for _ in range(length)]

# --- Backtracking ---
def backtracking_reconciliation(alice_key, bob_key):
    return [alice_key[i] for i in range(len(alice_key)) if alice_key[i] == bob_key[i]]

# --- ECC Hashing ---
def ecc_hashing(key_bits):
    key_str = ''.join(map(str, key_bits))
    curve = registry.get_curve('secp256r1')
    priv_key = int(hashlib.sha256(key_str.encode()).hexdigest(), 16) % curve.field.n
    pub_key = priv_key * curve.g
    return hashlib.sha256(str(pub_key).encode()).hexdigest()

# --- AES Key Derivation (128-bit) ---
def derive_aes_key(secret_hash):
    # SHA-256 digest → take first 16 bytes = 128 bits
    return hashlib.sha256(secret_hash.encode()).digest()[:16]

# --- Encryption ---
def encrypt_message(message, secret_hash):
    key = derive_aes_key(secret_hash)
    cipher = AES.new(key, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(message.encode())
    return base64.b64encode(cipher.nonce + tag + ciphertext).decode()

# --- Decryption ---
def decrypt_message(encrypted_text, secret_hash):
    key = derive_aes_key(secret_hash)
    raw = base64.b64decode(encrypted_text)
    nonce, tag, ciphertext = raw[:16], raw[16:32], raw[32:]
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag).decode()

@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    decrypted_result = None

    if request.method == "POST":
        if "message" in request.form:  # Encryption form
            user_text = request.form["message"]

            # Generate fixed 128-bit QKD keys
            alice_key = qkd_key_generation()
            bob_key = qkd_key_generation()

            # Reconcile
            reconciled_key = backtracking_reconciliation(alice_key, bob_key)

            # Hash with ECC
            final_secret = ecc_hashing(reconciled_key)

            # Encrypt
            encrypted = encrypt_message(user_text, final_secret)

            result = {
                "input_text": user_text,
                "alice_key": alice_key,
                "bob_key": bob_key,
                "reconciled_key": reconciled_key,
                "final_secret": final_secret,
                "encrypted": encrypted
            }

        elif "ciphertext" in request.form and "secure_key" in request.form:  # Decryption form
            ciphertext = request.form["ciphertext"]
            secure_key = request.form["secure_key"]

            try:
                decrypted_message = decrypt_message(ciphertext, secure_key)
                decrypted_result = {
                    "ciphertext": ciphertext,
                    "secure_key": secure_key,
                    "decrypted_message": decrypted_message
                }
            except Exception as e:
                decrypted_result = {
                    "ciphertext": ciphertext,
                    "secure_key": secure_key,
                    "error": str(e)
                }

    return render_template("index.html", result=result, decrypted_result=decrypted_result)

if __name__ == "__main__":
    app.run()