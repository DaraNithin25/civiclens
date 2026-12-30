import os, io, math, uuid
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Optional
import jwt
from fastapi import FastAPI, Depends, HTTPException, UploadFile, File, Form, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, EmailStr, Field
from pwdlib import PasswordHash
from sqlalchemy import create_engine, String, Integer, Float, DateTime, ForeignKey, Text, UniqueConstraint, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, sessionmaker, Session
from PIL import Image
from openai import OpenAI

DATABASE_URL=os.getenv("DATABASE_URL","sqlite:///./civiclens.db")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql+psycopg://", 1)
elif DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)
engine=create_engine(DATABASE_URL, connect_args={"check_same_thread":False} if DATABASE_URL.startswith("sqlite") else {})
SessionLocal=sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
class Base(DeclarativeBase): pass
class User(Base):
    __tablename__="users"
    id:Mapped[int]=mapped_column(primary_key=True)
    name:Mapped[str]=mapped_column(String(100))
    email:Mapped[str]=mapped_column(String(255),unique=True,index=True)
    password_hash:Mapped[str]=mapped_column(String(255))
    role:Mapped[str]=mapped_column(String(20),default="citizen")
    created_at:Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))
class Issue(Base):
    __tablename__="issues"
    id:Mapped[int]=mapped_column(primary_key=True)
    title:Mapped[str]=mapped_column(String(180))
    description:Mapped[str]=mapped_column(Text,default="")
    category:Mapped[str]=mapped_column(String(30),index=True)
    severity:Mapped[str]=mapped_column(String(20),index=True)
    status:Mapped[str]=mapped_column(String(30),default="Reported",index=True)
    latitude:Mapped[float]=mapped_column(Float)
    longitude:Mapped[float]=mapped_column(Float)
    photo_path:Mapped[str]=mapped_column(String(500))
    fix_photo_path:Mapped[Optional[str]]=mapped_column(String(500),nullable=True)
    department:Mapped[Optional[str]]=mapped_column(String(100),nullable=True)
    reporter_id:Mapped[int]=mapped_column(ForeignKey("users.id"))
    created_at:Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc),index=True)
    reporter=relationship("User")
    votes=relationship("Upvote",cascade="all, delete-orphan")
class Upvote(Base):
    __tablename__="upvotes"
    __table_args__=(UniqueConstraint("user_id","issue_id",name="uq_user_issue_vote"),)
    id:Mapped[int]=mapped_column(primary_key=True)
    user_id:Mapped[int]=mapped_column(ForeignKey("users.id"))
    issue_id:Mapped[int]=mapped_column(ForeignKey("issues.id",ondelete="CASCADE"))
    created_at:Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))
class StatusHistory(Base):
    __tablename__="status_history"
    id:Mapped[int]=mapped_column(primary_key=True)
    issue_id:Mapped[int]=mapped_column(ForeignKey("issues.id",ondelete="CASCADE"),index=True)
    actor_id:Mapped[int]=mapped_column(ForeignKey("users.id"))
    status:Mapped[str]=mapped_column(String(30))
    note:Mapped[Optional[str]]=mapped_column(Text,nullable=True)
    created_at:Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))
Base.metadata.create_all(engine)
Path(os.getenv("UPLOAD_DIR","uploads")).mkdir(parents=True,exist_ok=True)
app=FastAPI(title="CivicLens API",version="1.0.0")
app.add_middleware(CORSMiddleware,allow_origins=os.getenv("CORS_ORIGINS","http://localhost:5173").split(","),allow_credentials=True,allow_methods=["*"],allow_headers=["*"])
UPLOAD_DIR=Path(os.getenv("UPLOAD_DIR","uploads"))
app.mount("/uploads",StaticFiles(directory=str(UPLOAD_DIR)),name="uploads")
passwords=PasswordHash.recommended()
CATEGORIES={"pothole","garbage","streetlight","drainage","other"}
SEVERITIES={"low","medium","high"}
STATUSES={"Reported","Assigned","In Progress","Fixed","Closed","Reopened"}
DEPARTMENTS=["Roads","Sanitation","Electrical","Stormwater","General"]
def db():
    s=SessionLocal()
    try: yield s
    finally: s.close()
def token_for(u):
    exp=datetime.now(timezone.utc)+timedelta(minutes=int(os.getenv("ACCESS_TOKEN_MINUTES","10080")))
    return jwt.encode({"sub":str(u.id),"role":u.role,"exp":exp},os.getenv("JWT_SECRET","dev-only-change-me"),algorithm="HS256")
def current_user(token:str=__import__("fastapi").Depends(lambda:None),s:Session=Depends(db)):
    from fastapi.security import OAuth2PasswordBearer
    # Header is parsed explicitly to keep the API usable from the browser's bearer token.
    return None
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
bearer=HTTPBearer(auto_error=False)
def user_required(creds:HTTPAuthorizationCredentials=Depends(bearer),s:Session=Depends(db)):
    if not creds: raise HTTPException(401,"Sign in required")
    try: uid=jwt.decode(creds.credentials,os.getenv("JWT_SECRET","dev-only-change-me"),algorithms=["HS256"])["sub"]
    except Exception: raise HTTPException(401,"Invalid or expired session")
    u=s.get(User,int(uid))
    if not u: raise HTTPException(401,"Account not found")
    return u
def optional_user(creds:HTTPAuthorizationCredentials=Depends(bearer),s:Session=Depends(db)):
    if not creds: return None
    try: uid=jwt.decode(creds.credentials,os.getenv("JWT_SECRET","dev-only-change-me"),algorithms=["HS256"])["sub"]
    except Exception: return None
    return s.get(User,int(uid))
def admin_required(u:User=Depends(user_required)):
    if u.role!="admin": raise HTTPException(403,"Administrator access required")
    return u
def public_issue(i:Issue,s:Session,viewer:Optional[User]=None):
    votes=s.query(Upvote).filter_by(issue_id=i.id).count()
    return {"id":i.id,"title":i.title,"description":i.description,"category":i.category,"severity":i.severity,"status":i.status,"latitude":i.latitude,"longitude":i.longitude,"photo_url":"/uploads/"+i.photo_path,"fix_photo_url":("/uploads/"+i.fix_photo_path) if i.fix_photo_path else None,"department":i.department,"votes":votes,"created_at":i.created_at.isoformat(),"is_reporter":bool(viewer and viewer.id==i.reporter_id),"has_voted":bool(viewer and s.query(Upvote).filter_by(issue_id=i.id,user_id=viewer.id).first())}
def distance_m(a,b,c,d):
    r=6371000;p1=math.radians(a);p2=math.radians(c)
    x=math.sin((p2-p1)/2)**2+math.cos(p1)*math.cos(p2)*math.sin(math.radians(d-b)/2)**2
    return 2*r*math.asin(math.sqrt(x))
def save_image(data:bytes):
    if len(data)>5*1024*1024: raise HTTPException(413,"Image must be 5 MB or smaller")
    try:
        im=Image.open(io.BytesIO(data)); im.verify()
        im=Image.open(io.BytesIO(data))
        if im.format not in {"JPEG","PNG","WEBP"}: raise ValueError()
        im=im.convert("RGB")
        out=io.BytesIO(); im.save(out,format="JPEG",quality=88,optimize=True)
    except Exception: raise HTTPException(400,"Upload a valid JPEG, PNG or WebP image")
    name=f"{uuid.uuid4().hex}.jpg"; (UPLOAD_DIR/name).write_bytes(out.getvalue())
    return name
class Signup(BaseModel):
    name:str=Field(min_length=2,max_length=100)
    email:EmailStr
    password:str=Field(min_length=8,max_length=128)
class Login(BaseModel):
    email:EmailStr
    password:str
class IssueUpdate(BaseModel):
    status:Optional[str]=None
class Assign(BaseModel):
    department:str
class AIResult(BaseModel):
    category:str
    severity:str
@app.get("/api/health")
def health(): return {"ok":True,"service":"civiclens"}
@app.post("/api/auth/signup")
def signup(body:Signup,s:Session=Depends(db)):
    email=str(body.email).lower()
    if s.query(User).filter(func.lower(User.email)==email).first(): raise HTTPException(409,"Email already registered")
    role="admin" if email==os.getenv("ADMIN_EMAIL","").lower() and os.getenv("ADMIN_EMAIL") else "citizen"
    u=User(name=body.name,email=email,password_hash=passwords.hash(body.password),role=role); s.add(u); s.commit(); s.refresh(u)
    return {"access_token":token_for(u),"token_type":"bearer","user":{"id":u.id,"name":u.name,"email":u.email,"role":u.role}}
@app.post("/api/auth/login")
def login(body:Login,s:Session=Depends(db)):
    u=s.query(User).filter(func.lower(User.email)==str(body.email).lower()).first()
    if not u or not passwords.verify(body.password,u.password_hash): raise HTTPException(401,"Incorrect email or password")
    return {"access_token":token_for(u),"token_type":"bearer","user":{"id":u.id,"name":u.name,"email":u.email,"role":u.role}}
@app.get("/api/auth/me")
def me(u:User=Depends(user_required)): return {"id":u.id,"name":u.name,"email":u.email,"role":u.role}
@app.post("/api/ai/classify",response_model=AIResult)
async def classify(photo:UploadFile=File(...),u:User=Depends(user_required)):
    data=await photo.read()
    if len(data)>5*1024*1024: raise HTTPException(413,"Image must be 5 MB or smaller")
    if not os.getenv("OPENAI_API_KEY"): return {"category":"other","severity":"low"}
    try:
        import base64
        Image.open(io.BytesIO(data)).verify()
        client=OpenAI(api_key=os.getenv("OPENAI_API_KEY"))
        result=client.chat.completions.create(model=os.getenv("OPENAI_MODEL","gpt-4o-mini"),response_format={"type":"json_object"},messages=[{"role":"system","content":"Classify the visible civic infrastructure issue. Return JSON only with category (pothole, garbage, streetlight, drainage, other) and severity (low, medium, high). Severity reflects public safety and urgency. If uncertain use other and low."},{"role":"user","content":[{"type":"text","text":"Classify this civic issue photo."},{"type":"image_url","image_url":{"url":"data:"+ (photo.content_type or "image/jpeg")+";base64,"+base64.b64encode(data).decode()}}]}],max_tokens=100)
        import json
        obj=json.loads(result.choices[0].message.content)
        cat=obj.get("category"); sev=obj.get("severity")
        if cat not in CATEGORIES or sev not in SEVERITIES: raise ValueError("Invalid model output")
        return {"category":cat,"severity":sev}
    except Exception: return {"category":"other","severity":"low"}
@app.post("/api/issues")
async def create_issue(title:str=Form(...),description:str=Form(""),category:str=Form(...),severity:str=Form(...),latitude:float=Form(...),longitude:float=Form(...),photo:UploadFile=File(...),u:User=Depends(user_required),s:Session=Depends(db)):
    if category not in CATEGORIES or severity not in SEVERITIES: raise HTTPException(422,"Invalid category or severity")
    if not (-90<=latitude<=90 and -180<=longitude<=180): raise HTTPException(422,"Invalid coordinates")
    data=await photo.read()
    for existing in s.query(Issue).filter(Issue.category==category,Issue.status!="Closed").all():
        if distance_m(latitude,longitude,existing.latitude,existing.longitude)<=50:
            raise HTTPException(409,"A similar open report already exists within 50 metres (issue #"+str(existing.id)+")")
    saved=save_image(data)
    i=Issue(title=title[:180],description=description[:5000],category=category,severity=severity,latitude=latitude,longitude=longitude,photo_path=saved,reporter_id=u.id)
    s.add(i); s.flush(); s.add(StatusHistory(issue_id=i.id,actor_id=u.id,status="Reported",note="Issue reported")); s.commit(); s.refresh(i)
    return public_issue(i,s,u)
@app.get("/api/issues")
def list_issues(category:Optional[str]=None,status:Optional[str]=None,severity:Optional[str]=None,mine:bool=False,u:Optional[User]=Depends(lambda:None),s:Session=Depends(db)):
    # Public issue map intentionally omits reporter identity; optional auth is handled via header below.
    q=s.query(Issue)
    if category and category in CATEGORIES: q=q.filter(Issue.category==category)
    if status: q=q.filter(Issue.status==status)
    if severity and severity in SEVERITIES: q=q.filter(Issue.severity==severity)
    if mine:
        raise HTTPException(401,"Use /api/my-issues for your reports")
    rows=q.all()
    rows.sort(key=lambda i:(0 if i.severity=="high" else 1 if i.severity=="medium" else 2,-s.query(Upvote).filter_by(issue_id=i.id).count(),i.created_at))
    return [public_issue(i,s) for i in rows]
@app.get("/api/my-issues")
def my_issues(u:User=Depends(user_required),s:Session=Depends(db)):
    return [public_issue(i,s,u) for i in s.query(Issue).filter_by(reporter_id=u.id).order_by(Issue.created_at.desc()).all()]
@app.get("/api/issues/{issue_id}")
def issue_detail(issue_id:int,u:Optional[User]=Depends(optional_user),s:Session=Depends(db)):
    i=s.get(Issue,issue_id)
    if not i: raise HTTPException(404,"Issue not found")
    out=public_issue(i,s,u)
    out["timeline"]=[{"status":h.status,"note":h.note,"created_at":h.created_at.isoformat()} for h in s.query(StatusHistory).filter_by(issue_id=i.id).order_by(StatusHistory.created_at).all()]
    return out
@app.get("/api/nearby-issues")
def nearby(category:str,latitude:float,longitude:float,u:User=Depends(user_required),s:Session=Depends(db)):
    if category not in CATEGORIES: raise HTTPException(422,"Invalid category")
    rows=s.query(Issue).filter(Issue.category==category,Issue.status!="Closed").all()
    return [dict(public_issue(i,s,u),distance_m=round(distance_m(latitude,longitude,i.latitude,i.longitude))) for i in rows if distance_m(latitude,longitude,i.latitude,i.longitude)<=500]
@app.post("/api/issues/{issue_id}/upvote")
def upvote(issue_id:int,u:User=Depends(user_required),s:Session=Depends(db)):
    i=s.get(Issue,issue_id)
    if not i: raise HTTPException(404,"Issue not found")
    if i.status=="Closed": raise HTTPException(409,"Closed issues cannot be upvoted")
    if s.query(Upvote).filter_by(issue_id=issue_id,user_id=u.id).first(): raise HTTPException(409,"You already supported this issue")
    s.add(Upvote(issue_id=issue_id,user_id=u.id)); s.commit()
    return {"votes":s.query(Upvote).filter_by(issue_id=issue_id).count()}
@app.post("/api/issues/{issue_id}/assign")
def assign(issue_id:int,body:Assign,u:User=Depends(admin_required),s:Session=Depends(db)):
    if body.department not in DEPARTMENTS: raise HTTPException(422,"Unknown department")
    i=s.get(Issue,issue_id)
    if not i: raise HTTPException(404,"Issue not found")
    if i.status not in {"Reported","Reopened"}: raise HTTPException(409,"Only Reported or Reopened issues can be assigned")
    i.department=body.department; i.status="Assigned"; s.add(StatusHistory(issue_id=i.id,actor_id=u.id,status="Assigned",note=f"Assigned to {body.department}")); s.commit()
    return public_issue(i,s)
@app.post("/api/issues/{issue_id}/status")
def update_status(issue_id:int,status:str=Form(...),note:str=Form(""),photo:Optional[UploadFile]=File(None),u:User=Depends(user_required),s:Session=Depends(db)):
    i=s.get(Issue,issue_id)
    if not i: raise HTTPException(404,"Issue not found")
    allowed={"Assigned":{"In Progress"},"In Progress":{"Fixed"}}
    if status=="Fixed":
        if u.role!="admin": raise HTTPException(403,"Only admins can mark an issue Fixed")
        if i.status not in {"Assigned","In Progress"}: raise HTTPException(409,"Invalid status transition")
        if not photo: raise HTTPException(422,"A fix photo is required")
        i.fix_photo_path=save_image(await photo.read())
    elif status in {"Closed","Reopened"}:
        if u.id!=i.reporter_id: raise HTTPException(403,"Only the original reporter can review the fix")
        if i.status!="Fixed": raise HTTPException(409,"Only Fixed issues can be reviewed")
        if status=="Reopened":
            i.status="Reopened"
            # Persist final state as Reopened; admin re-assignment will move it to Assigned.
        else: i.status="Closed"
    else:
        if u.role!="admin": raise HTTPException(403,"Only admins can update work status")
        if status not in allowed.get(i.status,set()): raise HTTPException(409,"Invalid status transition")
    if status!="Reopened": i.status=status
    s.add(StatusHistory(issue_id=i.id,actor_id=u.id,status=status,note=note or None)); s.commit()
    return public_issue(i,s,u)
@app.get("/api/admin/dashboard")
def dashboard(u:User=Depends(admin_required),s:Session=Depends(db)):
    rows=s.query(Issue).all()
    ordered=sorted(rows,key=lambda i:(0 if i.severity=="high" else 1 if i.severity=="medium" else 2,-s.query(Upvote).filter_by(issue_id=i.id).count(),i.created_at))
    return {"counts":{st:sum(i.status==st for i in rows) for st in STATUSES},"issues":[public_issue(i,s) for i in ordered]}
