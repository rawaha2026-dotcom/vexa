import os
import json
import sqlite3
import hashlib
import secrets
import tempfile
from datetime import datetime, timezone
from fastapi import FastAPI, UploadFile, File, Form, Request, Header
from fastapi.responses import HTMLResponse, JSONResponse, FileResponse
import uvicorn
from google import genai
from google.genai import types

GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "")
client = genai.Client(api_key=GEMINI_API_KEY)

SHAM_CASH_ACCOUNT = "0ef856a2dbbd907bcaf4fa7b3d90ce5d"
SUBSCRIPTION_PRICE = "5 دولار (أو ما يعادلها بالليرة السورية)"
SUBSCRIPTION_CREDITS = 50
OWNER_SECRET_PIN = "VEXA2026"

app = FastAPI(title="VEXA AI Secure")
DB_PATH = "vexa_security.db"
def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            agreed_terms_at TEXT NOT NULL,
            ip_address TEXT,
            session_token TEXT,
            credits_left INTEGER DEFAULT 3
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS used_receipts (
            transaction_id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            verified_at TEXT NOT NULL
        )
    """)
    try:
        c.execute("ALTER TABLE users ADD COLUMN credits_left INTEGER DEFAULT 3")
    except Exception:
        pass
    conn.commit()
    conn.close()

init_db()

def hash_password(password: str, salt: str) -> str:
    return hashlib.sha256((salt + password).encode("utf-8")).hexdigest()

def validate_strong_password(pw: str) -> bool:
    return len(pw) == 8
def get_best_models():
    try:
        models = [
            m.name.replace("models/", "")
            for m in client.models.list()
            if "generateContent" in (m.supported_actions or []) and "gemini" in m.name.lower()
        ]
        return models[:5] if models else ['gemini-3.8-flash', 'gemini-3.5-flash-lite']
    except Exception:
        return ['gemini-3.8-flash', 'gemini-3.5-flash-lite']

def build_prompt(target_lang: str) -> str:
    return f"""
You are VEXA, an ultra-intelligent multimodal business & financial assistant.
Analyze the attached content (audio, video, image, PDF, or text) with extreme precision.
Respond strictly in the following language: ({target_lang}).
Return ONLY valid JSON with these exact keys:
{{
  "content_type": "Type of analyzed content",
  "summary": "Concise executive summary in 2 sentences",
  "tasks": ["Extracted task, order item, quantity, price, address, or phone number 1", "Item 2"],
  "schedule": "Any mentioned date, day, or time, or equivalent of: No schedule specified",
  "reply": "Professional, polite ready-to-send reply in the appropriate dialect/tone",
  "installments": {{
    "has_installments": true,
    "currency": "USD or SYP or SAR etc.",
    "total_amount": 0,
    "paid_amount": 0,
    "months": 1
  }}
}}
If there is NO mention of installments, partial payment, or deferred payment, set "has_installments" to false and numbers to 0.
"""

@app.get("/", response_class=HTMLResponse)
async def serve_home():
    with open("index.html", "r", encoding="utf-8") as f:
        return f.read()

@app.get("/manifest.json")
async def serve_manifest():
    return FileResponse("manifest.json", media_type="application/manifest+json")

@app.get("/sw.js")
async def serve_sw():
    return HTMLResponse(content="self.addEventListener('fetch', function(e) {});", media_type="application/javascript")
@app.get("/icon-192.png")
@app.get("/icon-512.png")
async def serve_app_icon():
    svg_icon = '''<svg xmlns="http://w3.org" viewBox="0 0 512 512">
  <defs>
    <linearGradient id="g" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#2563eb"/>
      <stop offset="100%" stop-color="#7c3aed"/>
    </linearGradient>
  </defs>
  <rect width="512" height="512" rx="115" fill="url(#g)"/>
  <text x="50%" y="54%" dominant-baseline="middle" text-anchor="middle" fill="#ffffff" font-family="sans-serif" font-weight="900" font-size="310">V</text>
</svg>'''
    return HTMLResponse(content=svg_icon, media_type="image/svg+xml")

@app.get("/api/me")
async def get_my_status(authorization: str = Header(None)):
    if not authorization:
        return JSONResponse(content={"error": "غير مسجل"}, status_code=403)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT full_name, credits_left FROM users WHERE session_token = ?", (authorization,))
    row = c.fetchone()
    conn.close()
    if not row:
        return JSONResponse(content={"error": "جلسة غير صالحة"}, status_code=403)
    return JSONResponse(content={
        "full_name": row[0],
        "credits_left": row[1],
        "sham_cash_account": SHAM_CASH_ACCOUNT,
        "price": SUBSCRIPTION_PRICE
    })

@app.post("/api/owner-unlock")
async def owner_unlock(pin: str = Form(...), authorization: str = Header(None)):
    if not authorization:
        return JSONResponse(content={"error": "سجل الدخول بحسابك أولاً."}, status_code=403)
    if pin.strip() != OWNER_SECRET_PIN:
        return JSONResponse(content={"error": "رمز المالك غير صحيح!"}, status_code=401)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("UPDATE users SET credits_left = 9999 WHERE session_token = ?", (authorization,))
    conn.commit()
    conn.close()
    return JSONResponse(content={"success": True, "credits_left": 9999})
@app.post("/api/register")
async def register_user(
    request: Request,
    full_name: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    pledge: str = Form(...)
):
    full_name = full_name.strip()
    email = email.strip().lower()

    if len(full_name.split()) < 2:
        return JSONResponse(content={"error": "يجب إدخال الاسم الكامل (الاسم الأول واسم العائلة)."}, status_code=400)
    if not email.endswith("@gmail.com"):
        return JSONResponse(content={"error": "يُشترط التسجيل بحساب Google حقيقي ينتهي بـ @gmail.com فقط."}, status_code=400)
    if not validate_strong_password(password):
        return JSONResponse(content={"error": "يجب أن تتكون كلمة المرور من 8 خانات بالضبط."}, status_code=400)
    if pledge.strip() != "أوافق وأتحمل المسؤولية":
        return JSONResponse(content={"error": "يجب كتابة عبارة التعهد القانوني بدقة: أوافق وأتحمل المسؤولية"}, status_code=400)

    salt = secrets.token_hex(16)
    pw_hash = hash_password(password, salt)
    token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc).isoformat()
    client_ip = request.client.host if request.client else "unknown"

    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute(
            "INSERT INTO users (full_name, email, password_hash, salt, agreed_terms_at, ip_address, session_token, credits_left) VALUES (?, ?, ?, ?, ?, ?, ?, 3)",
            (full_name, email, pw_hash, salt, now, client_ip, token)
        )
        conn.commit()
        conn.close()
        return JSONResponse(content={
            "token": token,
            "full_name": full_name,
            "credits_left": 3,
            "sham_cash_account": SHAM_CASH_ACCOUNT,
            "price": SUBSCRIPTION_PRICE
        })
    except sqlite3.IntegrityError:
        return JSONResponse(content={"error": "هذا البريد مسجل مسبقاً! انتقل لتبويب تسجيل الدخول."}, status_code=400)

@app.post("/api/login")
async def login_user(email: str = Form(...), password: str = Form(...)):
    email = email.strip().lower()
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT id, full_name, password_hash, salt, credits_left FROM users WHERE email = ?", (email,))
    row = c.fetchone()

    if not row:
        conn.close()
        return JSONResponse(content={"error": "الحساب غير موجود. يرجى إنشاء حساب جديد أولاً."}, status_code=401)

    user_id, full_name, stored_hash, salt, credits_left = row
    if hash_password(password, salt) != stored_hash:
        conn.close()
        return JSONResponse(content={"error": "كلمة المرور غير صحيحة."}, status_code=401)

    new_token = secrets.token_urlsafe(32)
    c.execute("UPDATE users SET session_token = ? WHERE id = ?", (new_token, user_id))
    conn.commit()
    conn.close()
    return JSONResponse(content={
        "token": new_token,
        "full_name": full_name,
        "credits_left": credits_left if credits_left is not None else 3,
        "sham_cash_account": SHAM_CASH_ACCOUNT,
        "price": SUBSCRIPTION_PRICE
    })
@app.post("/api/verify-payment")
async def verify_sham_cash(
    receipt: UploadFile = File(...),
    authorization: str = Header(None)
):
    if not authorization:
        return JSONResponse(content={"error": "يجب تسجيل الدخول أولاً."}, status_code=403)

    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT id, credits_left FROM users WHERE session_token = ?", (authorization,))
    user = c.fetchone()
    if not user:
        conn.close()
        return JSONResponse(content={"error": "جلسة غير صالحة."}, status_code=403)
    user_id, current_credits = user[0], (user[1] or 0)

    temp_path = None
    uploaded_file = None
    try:
        suffix = os.path.splitext(receipt.filename)[1] or ".jpg"
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
            tmp.write(await receipt.read())
            temp_path = tmp.name

        uploaded_file = client.files.upload(file=temp_path)
        verify_prompt = f"""
You are a strict financial auditor verifying a payment receipt from the Syrian payment app "Sham Cash" (شام كاش).
Examine the uploaded screenshot carefully:
1. Is this a genuine Sham Cash transfer receipt showing a completed/successful transfer?
2. Does the recipient account/code match "{SHAM_CASH_ACCOUNT}"?
3. Extract the unique Transaction ID / Reference Number (رقم العملية / رقم المرجع).
4. Extract the transferred amount and currency.

Return ONLY valid JSON:
{{
  "is_valid_receipt": true,
  "transaction_id": "exact transaction number string",
  "recipient_matched": true,
  "amount": "extracted amount",
  "rejection_reason": "Arabic explanation if invalid, or empty string if valid"
}}
"""
        response = None
        for model_name in get_best_models():
            try:
                response = client.models.generate_content(
                    model=model_name,
                    contents=[uploaded_file, verify_prompt],
                    config=types.GenerateContentConfig(response_mime_type="application/json")
                )
                if response and response.text:
                    break
            except Exception:
                continue

        if not response or not response.text:
            conn.close()
            return JSONResponse(content={"error": "تعذر قراءة الصورة حالياً، حاول بعد ثوانٍ."}, status_code=500)

        audit = json.loads(response.text)
        tx_id = str(audit.get("transaction_id") or "").strip()

        if not audit.get("is_valid_receipt") or not audit.get("recipient_matched") or not tx_id:
            conn.close()
            reason = audit.get("rejection_reason") or "الإيصال غير صالح أو لم يتم التحويل إلى كود شام كاش الصحيح."
            return JSONResponse(content={"error": reason}, status_code=400)

        c.execute("SELECT user_id FROM used_receipts WHERE transaction_id = ?", (tx_id,))
        if c.fetchone():
            conn.close()
            return JSONResponse(content={"error": f"هذا الإيصال (رقم العملية {tx_id}) مستخدم مسبقاً!"}, status_code=400)

        now = datetime.now(timezone.utc).isoformat()
        new_credits = current_credits + SUBSCRIPTION_CREDITS
        c.execute("INSERT INTO used_receipts (transaction_id, user_id, verified_at) VALUES (?, ?, ?)", (tx_id, user_id, now))
        c.execute("UPDATE users SET credits_left = ? WHERE id = ?", (new_credits, user_id))
        conn.commit()
        conn.close()

        return JSONResponse(content={
            "success": True,
            "credits_left": new_credits,
            "message": f"تم التحقق من إيصال شام كاش (رقم {tx_id}) بنجاح! تم شحن حسابك بـ {SUBSCRIPTION_CREDITS} محاولة."
        })
    except Exception as e:
        conn.close()
        return JSONResponse(content={"error": str(e)}, status_code=500)
    finally:
        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)
        if uploaded_file:
            try:
                client.files.delete(name=uploaded_file.name)
            except Exception:
                pass
@app.post("/analyze")
async def analyze_content(
    file: UploadFile = File(None),
    text_content: str = Form(None),
    target_lang: str = Form("Arabic"),
    authorization: str = Header(None)
):
    if not authorization:
        return JSONResponse(content={"error": "وصول مرفوض! يجب تسجيل الدخول بحساب موثق أولاً."}, status_code=403)

    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT id, credits_left FROM users WHERE session_token = ?", (authorization,))
    user = c.fetchone()
    if not user:
        conn.close()
        return JSONResponse(content={"error": "انتهت الجلسة. أعد تسجيل الدخول."}, status_code=403)

    user_id, credits_left = user[0], (user[1] if user[1] is not None else 0)
    if credits_left <= 0:
        conn.close()
        return JSONResponse(content={
            "payment_required": True,
            "sham_cash_account": SHAM_CASH_ACCOUNT,
            "price": SUBSCRIPTION_PRICE,
            "error": "انتهت محاولاتك المجانية الثلاث! يرجى الدفع عبر شام كاش لمتابعة الاستخدام."
        }, status_code=402)

    temp_path = None
    uploaded_gemini_file = None
    try:
        contents = []
        if text_content:
            contents.append(f"Text content to analyze:\n{text_content}")
        elif file:
            suffix = os.path.splitext(file.filename)[1] or ".bin"
            with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
                tmp.write(await file.read())
                temp_path = tmp.name
            uploaded_gemini_file = client.files.upload(file=temp_path)
            contents.append(uploaded_gemini_file)
        else:
            conn.close()
            return JSONResponse(content={"error": "No content provided."}, status_code=400)

        contents.append(build_prompt(target_lang))

        response = None
        last_error = None
        for model_name in get_best_models():
            try:
                response = client.models.generate_content(
                    model=model_name,
                    contents=contents,
                    config=types.GenerateContentConfig(response_mime_type="application/json")
                )
                if response and response.text:
                    break
            except Exception as err:
                last_error = err
                continue

        if not response or not response.text:
            conn.close()
            raise last_error or Exception("جميع النماذج مشغولة حالياً، حاول بعد ثوانٍ.")
        updated_credits = max(0, credits_left - 1)
        c.execute("UPDATE users SET credits_left = ? WHERE id = ?", (updated_credits, user_id))
        conn.commit()
        conn.close()

        result_data = json.loads(response.text)
        result_data["credits_left"] = updated_credits

        inst = result_data.get("installments") or {}
        if inst.get("has_installments"):
            total = float(inst.get("total_amount") or 0)
            paid = float(inst.get("paid_amount") or 0)
            months = max(1, int(inst.get("months") or 1))
            remaining = max(0.0, total - paid)
            monthly_payment = round(remaining / months, 2)
            currency = inst.get("currency", "")

            schedule_rows = [
                {"installment_num": m, "amount": monthly_payment, "status": "مستحق / قيد السداد"}
                for m in range(1, months + 1)
            ]
            result_data["installment_plan"] = {
                "total": total, "paid": paid, "remaining": remaining,
                "months": months, "monthly_payment": monthly_payment,
                "currency": currency, "rows": schedule_rows
            }

        return JSONResponse(content=result_data)

    except Exception as e:
        if conn:
            conn.close()
        return JSONResponse(content={"error": str(e)}, status_code=500)
    finally:
        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)
        if uploaded_gemini_file:
            try:
                client.files.delete(name=uploaded_gemini_file.name)
            except Exception:
                pass

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port)
