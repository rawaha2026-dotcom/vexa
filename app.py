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
            session_token TEXT
        )
    """)
    conn.commit()
    conn.close()

init_db()

def hash_password(password: str, salt: str) -> str:
    return hashlib.sha256((salt + password).encode("utf-8")).hexdigest()

def validate_strong_password(pw: str) -> bool:
    return len(pw) == 8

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
            "INSERT INTO users (full_name, email, password_hash, salt, agreed_terms_at, ip_address, session_token) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (full_name, email, pw_hash, salt, now, client_ip, token)
        )
        conn.commit()
        conn.close()
        return JSONResponse(content={"token": token, "full_name": full_name, "email": email})
    except sqlite3.IntegrityError:
        return JSONResponse(content={"error": "هذا البريد مسجل مسبقاً! انتقل لتبويب تسجيل الدخول."}, status_code=400)

@app.post("/api/login")
async def login_user(email: str = Form(...), password: str = Form(...)):
    email = email.strip().lower()
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT id, full_name, password_hash, salt FROM users WHERE email = ?", (email,))
    row = c.fetchone()

    if not row:
        conn.close()
        return JSONResponse(content={"error": "الحساب غير موجود. يرجى إنشاء حساب جديد أولاً."}, status_code=401)

    user_id, full_name, stored_hash, salt = row
    if hash_password(password, salt) != stored_hash:
        conn.close()
        return JSONResponse(content={"error": "كلمة المرور غير صحيحة."}, status_code=401)

    new_token = secrets.token_urlsafe(32)
    c.execute("UPDATE users SET session_token = ? WHERE id = ?", (new_token, user_id))
    conn.commit()
    conn.close()
    return JSONResponse(content={"token": new_token, "full_name": full_name, "email": email})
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
    c.execute("SELECT id FROM users WHERE session_token = ?", (authorization,))
    if not c.fetchone():
        conn.close()
        return JSONResponse(content={"error": "انتهت الجلسة أو الرمز غير صالح. أعد تسجيل الدخول."}, status_code=403)
    conn.close()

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
            return JSONResponse(content={"error": "No content provided."}, status_code=400)

        contents.append(build_prompt(target_lang))

        try:
            available_models = [
                m.name.replace("models/", "")
                for m in client.models.list()
                if "generateContent" in (m.supported_actions or []) and "gemini" in m.name.lower()
            ]
        except Exception:
            available_models = []

        models_to_try = available_models[:5] if available_models else ['gemini-3.8-flash', 'gemini-3.5-flash-lite']
        response = None
        last_error = None

        for model_name in models_to_try:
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
            raise last_error or Exception("جميع النماذج مشغولة حالياً، حاول بعد ثوانٍ.")

        result_data = json.loads(response.text)
        inst = result_data.get("installments") or {}
        if inst.get("has_installments"):
            total = float(inst.get("total_amount") or 0)
            paid = float(inst.get("paid_amount") or 0)
            months = max(1, int(inst.get("months") or 1))
            remaining = max(0.0, total - paid)
            monthly_payment = round(remaining / months, 2)
            currency = inst.get("currency", "")

            schedule_rows = []
            for m in range(1, months + 1):
                schedule_rows.append({
                    "installment_num": m,
                    "amount": monthly_payment,
                    "status": "مستحق / قيد السداد"
                })

            result_data["installment_plan"] = {
                "total": total,
                "paid": paid,
                "remaining": remaining,
                "months": months,
                "monthly_payment": monthly_payment,
                "currency": currency,
                "rows": schedule_rows
            }

        return JSONResponse(content=result_data)

    except Exception as e:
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
