from fastapi import FastAPI, Depends, HTTPException, UploadFile, File, Form, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic_settings import BaseSettings
from sqlalchemy import create_engine, Column, Integer, String, Boolean, DateTime
from sqlalchemy.orm import declarative_base, sessionmaker, Session
from datetime import datetime, timedelta
from jose import jwt, JWTError
from passlib.hash import bcrypt
import os, shutil, uuid, zipfile, tempfile

# ---------------- Settings ----------------
class Settings(BaseSettings):
    secret_key: str = "change-me"
    db_url: str = "sqlite:///./rhema.db"
    admin_email: str = "admin@rhema.local"
    admin_password: str = "admin123"

settings = Settings()

app = FastAPI(title="Rhema Support")

# CORS — allow your production domain (add more origins if needed)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://support.rhemasys.in"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Health (HEAD /) and redirect GET / -> /web/
@app.head("/")
def head_ok():
    return Response(status_code=200)

@app.get("/")
def root_redirect():
    return RedirectResponse(url="/web/")

# ---------------- Database ----------------
engine = create_engine(
    settings.db_url,
    connect_args={"check_same_thread": False} if settings.db_url.startswith("sqlite") else {}
)
Base = declarative_base()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    email = Column(String, unique=True, index=True)
    password_hash = Column(String)
    is_admin = Column(Boolean, default=False)

class Device(Base):
    __tablename__ = "devices"
    id = Column(Integer, primary_key=True)
    mac = Column(String, unique=True, index=True)
    user_name = Column(String)
    email = Column(String)
    device_model = Column(String)
    fw_version = Column(String)
    created_at = Column(DateTime, default=datetime.utcnow)

class FileEntry(Base):
    __tablename__ = "files"
    id = Column(Integer, primary_key=True)
    kind = Column(String)  # manual | json | lesson | update
    lang = Column(String, default="en")
    title = Column(String)
    path = Column(String)
    device_model = Column(String, nullable=True)
    version = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

Base.metadata.create_all(engine)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# Seed admin once
with SessionLocal() as db:
    if not db.query(User).filter_by(email=settings.admin_email).first():
        db.add(User(
            email=settings.admin_email,
            password_hash=bcrypt.hash(settings.admin_password),
            is_admin=True
        ))
        db.commit()

# ---------------- Auth helpers ----------------
def create_token(data: dict, minutes: int = 120):
    to_encode = data.copy()
    to_encode["exp"] = datetime.utcnow() + timedelta(minutes=minutes)
    return jwt.encode(to_encode, settings.secret_key, algorithm="HS256")

def bearer_token(auth: str | None):
    if not auth or not auth.lower().startswith("bearer "):
        raise HTTPException(401, "Missing token")
    return auth.split(" ", 1)[1]

def require_admin(auth: str = Depends(bearer_token), db: Session = Depends(get_db)):
    try:
        payload = jwt.decode(auth, settings.secret_key, algorithms=["HS256"])
        if payload.get("role") != "admin":
            raise HTTPException(403, "Admin required")
    except JWTError:
        raise HTTPException(401, "Invalid token")

# ---------------- Routes: Admin / Devices / OTP ----------------
@app.post("/api/admin/login")
def admin_login(email: str = Form(...), password: str = Form(...), db: Session = Depends(get_db)):
    u = db.query(User).filter_by(email=email).first()
    if not u or not bcrypt.verify(password, u.password_hash) or not u.is_admin:
        raise HTTPException(401, "Invalid credentials")
    return {"access_token": create_token({"sub": u.email, "role": "admin"})}

@app.post("/api/register-device")
def register_device(payload: dict, db: Session = Depends(get_db)):
    mac = payload.get("mac")
    if not mac:
        raise HTTPException(400, "mac required")
    d = db.query(Device).filter_by(mac=mac).first()
    if not d:
        d = Device(mac=mac)
    d.user_name = payload.get("user_name")
    d.email = payload.get("email")
    d.device_model = payload.get("device_model")
    d.fw_version = payload.get("fw_version")
    db.add(d); db.commit()
    return {"ok": True, "device_id": d.id}

# OTP (demo)
_otps: dict[str, tuple[str, datetime]] = {}
@app.post("/api/auth/start")
def auth_start(payload: dict):
    mac = payload.get("mac")
    if not mac: raise HTTPException(400, "mac required")
    code = f"{uuid.uuid4().int % 1000000:06d}"
    _otps[mac] = (code, datetime.utcnow() + timedelta(minutes=5))
    return {"otp": code, "expires_in_sec": 300}

@app.post("/api/auth/verify")
def auth_verify(payload: dict):
    mac, otp = payload.get("mac"), payload.get("otp")
    code, exp = _otps.get(mac, (None, datetime.utcnow()))
    if not code or otp != code or datetime.utcnow() > exp:
        raise HTTPException(401, "Invalid or expired OTP")
    return {"access_token": create_token({"sub": mac, "role": "user"})}

# ---------------- Routes: Files (manual/json/lesson/update) ----------------
os.makedirs("content", exist_ok=True)

@app.post("/api/files/upload")
def upload_file(
    kind: str = Form(...), lang: str = Form("en"),
    device_model: str | None = Form(None), version: str | None = Form(None),
    file: UploadFile = File(...), _=Depends(require_admin), db: Session = Depends(get_db)
):
    title = file.filename
    folder = os.path.join("content", kind, lang)
    os.makedirs(folder, exist_ok=True)
    dest = os.path.join(folder, title)
    with open(dest, "wb") as f:
        shutil.copyfileobj(file.file, f)
    fe = FileEntry(kind=kind, lang=lang, title=title, path=dest,
                   device_model=device_model, version=version)
    db.add(fe); db.commit()
    return {"id": fe.id, "title": title}

@app.get("/api/files/list")
def list_files(lang: str = "en", type: str = "manual", db: Session = Depends(get_db)):
    rows = db.query(FileEntry).filter_by(lang=lang, kind=type).order_by(FileEntry.created_at.desc()).all()
    return {"items": [{"id": r.id, "title": r.title, "lang": r.lang, "version": r.version} for r in rows]}

@app.get("/api/files/download/{file_id}")
def download(file_id: int, db: Session = Depends(get_db)):
    r = db.query(FileEntry).filter_by(id=file_id).first()
    if not r or not os.path.exists(r.path): raise HTTPException(404, "Not found")
    return FileResponse(r.path, filename=r.title)

@app.get("/api/updates/latest")
def latest_update(device_model: str, db: Session = Depends(get_db)):
    row = db.query(FileEntry).filter_by(kind="update", device_model=device_model).order_by(FileEntry.created_at.desc()).first()
    if not row: raise HTTPException(404, "No update")
    return {"id": row.id, "version": row.version, "title": row.title}

@app.delete("/api/files/delete/{file_id}")
def delete_file(file_id: int, _=Depends(require_admin), db: Session = Depends(get_db)):
    r = db.query(FileEntry).filter_by(id=file_id).first()
    if not r: raise HTTPException(404, "Not found")
    try:
        if os.path.exists(r.path): os.remove(r.path)
    except Exception:
        pass
    db.delete(r); db.commit()
    return {"ok": True, "deleted": file_id}

# ---------------- Route: Upload WHOLE web app ZIP → serve at /web/ ----------------
@app.post("/api/app/upload")
def upload_app_zip(file: UploadFile = File(...), _=Depends(require_admin)):
    if not file.filename.lower().endswith(".zip"):
        raise HTTPException(400, "Upload a .zip")
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".zip")
    try:
        # save to temp
        with tmp as f:
            shutil.copyfileobj(file.file, f)
        # replace existing site/
        shutil.rmtree("site", ignore_errors=True)
        os.makedirs("site", exist_ok=True)
        # extract zip
        with zipfile.ZipFile(tmp.name, "r") as z:
            z.extractall("site")
        # sanity check
        idx = os.path.join("site", "index.html")
        if not os.path.exists(idx):
            raise HTTPException(400, "ZIP must contain index.html at root")
        return {"ok": True, "message": "App uploaded", "index": "/web/"}
    finally:
        try:
            os.unlink(tmp.name)
        except Exception:
            pass

# Serve uploaded (or committed) static site
os.makedirs("site", exist_ok=True)
app.mount("/web", StaticFiles(directory="site", html=True), name="web")
