from fastapi import FastAPI, APIRouter, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
import os, logging, uuid, random
from pathlib import Path
from pydantic import BaseModel, Field, ConfigDict, EmailStr
from typing import List, Optional
from datetime import datetime, timezone, timedelta
import jwt
from passlib.context import CryptContext

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
security = HTTPBearer()
JWT_SECRET = os.environ.get('JWT_SECRET', 'secret')
JWT_ALGORITHM = "HS256"

app = FastAPI(title="EduGuardian AI API")
api_router = APIRouter(prefix="/api")

# ============== MODELS ==============

class User(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    email: EmailStr
    name: str
    role: str
    department: Optional[str] = None
    semester: Optional[int] = None
    student_id: Optional[str] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class UserCreate(BaseModel):
    email: EmailStr
    password: str
    name: str
    role: str
    department: Optional[str] = None
    semester: Optional[int] = None

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class TokenResponse(BaseModel):
    token: str
    user: User

class RiskScore(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    student_id: str
    academic_risk: float
    behavioral_risk: float
    emotional_risk: float
    social_risk: float
    total_risk: float
    risk_category: str
    calculated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class Intervention(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    student_id: str
    intervention_plan: str
    primary_risk_factor: str
    action_items: List[str]
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class ChatRequest(BaseModel):
    message: str

class ChatResponse(BaseModel):
    response: str
    timestamp: datetime

# ============== AUTH ==============

def create_token(user_data: dict) -> str:
    payload = {
        "user_id": user_data["id"],
        "email": user_data["email"],
        "role": user_data["role"],
        "exp": datetime.now(timezone.utc) + timedelta(days=7)
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(credentials.credentials, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        return payload
    except:
        raise HTTPException(status_code=401, detail="Invalid token")

# ============== RISK CALCULATION ==============

def calculate_academic_risk(data: dict) -> float:
    score = 0
    att = data.get("attendance_percentage", 100)
    if att < 50: score += 30
    elif att < 75: score += 20
    elif att < 85: score += 10
    marks = data.get("internal_marks", 100)
    if marks < 40: score += 25
    elif marks < 60: score += 15
    elif marks < 75: score += 8
    score += min(data.get("assignment_delay_count", 0) * 3, 15)
    gpa = data.get("gpa", 10.0)
    if gpa < 5.0: score += 20
    elif gpa < 6.5: score += 12
    elif gpa < 7.5: score += 6
    score += min(data.get("backlogs", 0) * 5, 10)
    return min(score, 100)

def calculate_behavioral_risk(logs: list) -> float:
    if not logs: return 50
    recent = logs[-7:]
    avg_logins = sum(l.get("lms_login_count", 0) for l in recent) / len(recent)
    avg_study = sum(l.get("study_hours", 0) for l in recent) / len(recent)
    score = 0
    if avg_logins < 1: score += 40
    elif avg_logins < 2: score += 25
    elif avg_logins < 3: score += 10
    if avg_study < 2: score += 40
    elif avg_study < 4: score += 25
    elif avg_study < 6: score += 10
    return min(score, 100)

def calculate_emotional_risk(data: dict) -> float:
    score = 0
    stress = data.get("stress_level", 3)
    if stress >= 4: score += 35
    elif stress >= 3: score += 20
    sleep = data.get("sleep_hours", 7)
    if sleep < 5: score += 30
    elif sleep < 6: score += 18
    elif sleep < 7: score += 8
    motivation = data.get("motivation_level", 3)
    if motivation <= 2: score += 35
    elif motivation <= 3: score += 20
    return min(score, 100)

def calculate_social_risk(peers: int) -> float:
    if peers == 0: return 80
    elif peers <= 2: return 50
    elif peers <= 4: return 25
    return 10

async def calculate_student_risk(student_id: str) -> RiskScore:
    academic = await db.academic_records.find_one({"student_id": student_id}, {"_id": 0})
    behavior_logs = await db.behavior_logs.find({"student_id": student_id}, {"_id": 0}).sort("date", -1).limit(14).to_list(14)
    emotional = await db.emotional_surveys.find_one({"student_id": student_id}, {"_id": 0})
    peer_count = await db.peer_connections.count_documents({"student_id": student_id})
    ar = calculate_academic_risk(academic or {})
    br = calculate_behavioral_risk(behavior_logs)
    er = calculate_emotional_risk(emotional or {})
    sr = calculate_social_risk(peer_count)
    total = 0.4 * ar + 0.25 * br + 0.2 * er + 0.15 * sr
    category = "Safe" if total < 30 else ("Medium Risk" if total < 60 else "High Risk")
    risk = RiskScore(student_id=student_id, academic_risk=ar, behavioral_risk=br,
                     emotional_risk=er, social_risk=sr, total_risk=total, risk_category=category)
    doc = risk.model_dump()
    doc['calculated_at'] = doc['calculated_at'].isoformat()
    await db.risk_scores.replace_one({"student_id": student_id}, doc, upsert=True)
    return risk

# ============== AUTH ROUTES ==============

@api_router.post("/auth/register", response_model=TokenResponse)
async def register(user_data: UserCreate):
    existing = await db.users.find_one({"email": user_data.email})
    if existing:
        raise HTTPException(status_code=400, detail="Email already registered")
    user = User(email=user_data.email, name=user_data.name, role=user_data.role,
                department=user_data.department, semester=user_data.semester,
                student_id=f"STU{random.randint(100000, 999999)}" if user_data.role == "student" else None)
    doc = user.model_dump()
    doc['created_at'] = doc['created_at'].isoformat()
    doc['password'] = pwd_context.hash(user_data.password)
    await db.users.insert_one(doc)
    return TokenResponse(token=create_token(doc), user=user)

@api_router.post("/auth/login", response_model=TokenResponse)
async def login(credentials: UserLogin):
    user = await db.users.find_one({"email": credentials.email}, {"_id": 0})
    if not user or not pwd_context.verify(credentials.password, user["password"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    if isinstance(user['created_at'], str):
        user['created_at'] = datetime.fromisoformat(user['created_at'])
    return TokenResponse(token=create_token(user), user=User(**user))

# ============== STUDENT ROUTES ==============

@api_router.get("/student/dashboard")
async def get_student_dashboard(current_user: dict = Depends(verify_token)):
    sid = current_user["user_id"]
    risk_score = await db.risk_scores.find_one({"student_id": sid}, {"_id": 0})
    intervention = await db.interventions.find_one({"student_id": sid}, {"_id": 0})
    behavior_logs = await db.behavior_logs.find({"student_id": sid}, {"_id": 0}).sort("date", -1).limit(7).to_list(7)
    return {"risk_score": risk_score, "intervention": intervention, "recent_activity": behavior_logs}

@api_router.post("/student/calculate-risk")
async def trigger_risk_calc(current_user: dict = Depends(verify_token)):
    sid = current_user["user_id"]
    user = await db.users.find_one({"id": sid}, {"_id": 0})
    risk = await calculate_student_risk(sid)
    intervention = None
    if risk.total_risk >= 30:
        risks = {"Academic": risk.academic_risk, "Behavioral": risk.behavioral_risk,
                 "Emotional": risk.emotional_risk, "Social": risk.social_risk}
        primary = max(risks, key=risks.get)
        plan_text = f"""7-Day Intervention Plan for {user.get('name','Student')}

Primary concern: {primary} Risk ({risk.total_risk:.0f}/100)

Day 1-2: Assessment & Planning
- Review your current schedule and identify gaps
- Set specific daily study goals
- Connect with your academic advisor

Day 3-4: Active Improvement
- Increase daily study hours by 1-2 hours
- Complete all pending assignments
- Join a study group for difficult subjects

Day 5-6: Support & Resources
- Attend all classes and take notes
- Visit the library or learning center
- Practice self-care: sleep 7-8 hours

Day 7: Review & Commit
- Review progress made this week
- Set goals for the coming week
- Celebrate small wins!

Remember: Every small step counts. You can do this!"""
        iv = Intervention(student_id=sid, intervention_plan=plan_text,
                          primary_risk_factor=primary,
                          action_items=["Review study schedule", "Join study group",
                                        "Complete assignments", "Meet with advisor",
                                        "Track daily progress"])
        doc = iv.model_dump()
        doc['generated_at'] = doc['generated_at'].isoformat()
        await db.interventions.replace_one({"student_id": sid}, doc, upsert=True)
        intervention = iv
    return {"risk_score": risk, "intervention": intervention}

@api_router.post("/student/chat", response_model=ChatResponse)
async def chat(req: ChatRequest, current_user: dict = Depends(verify_token)):
    sid = current_user["user_id"]
    responses = [
        "Great question! I recommend breaking your study sessions into 25-minute focused blocks with 5-minute breaks. This is called the Pomodoro Technique!",
        "Based on your profile, focusing on consistent daily study habits will help improve your scores significantly.",
        "Remember to take care of your mental health too! Regular sleep, exercise, and social connections are key to academic success.",
        "Try creating a weekly study plan every Sunday. Allocate specific time slots for each subject.",
        "Don't hesitate to reach out to your professors during office hours. They are there to help you succeed!",
        "Practice past exam papers to get familiar with question patterns. This is one of the most effective study strategies.",
    ]
    response = random.choice(responses)
    await db.chat_history.insert_one({"student_id": sid, "role": "user", "content": req.message, "timestamp": datetime.now(timezone.utc).isoformat()})
    await db.chat_history.insert_one({"student_id": sid, "role": "assistant", "content": response, "timestamp": datetime.now(timezone.utc).isoformat()})
    return ChatResponse(response=response, timestamp=datetime.now(timezone.utc))

@api_router.get("/student/chat/history")
async def chat_history(current_user: dict = Depends(verify_token)):
    sid = current_user["user_id"]
    msgs = await db.chat_history.find({"student_id": sid}, {"_id": 0}).sort("timestamp", 1).limit(50).to_list(50)
    return {"messages": msgs}

# ============== FACULTY ROUTES ==============

@api_router.get("/faculty/dashboard")
async def faculty_dashboard(current_user: dict = Depends(verify_token)):
    if current_user["role"] != "faculty":
        raise HTTPException(status_code=403, detail="Faculty access required")
    high_risk = await db.risk_scores.find({"risk_category": "High Risk"}, {"_id": 0}).sort("total_risk", -1).limit(20).to_list(20)
    for r in high_risk:
        s = await db.users.find_one({"id": r["student_id"]}, {"_id": 0})
        if s:
            r["student_name"] = s.get("name", "Unknown")
            r["student_email"] = s.get("email", "")
            r["department"] = s.get("department", "")
    total = await db.users.count_documents({"role": "student"})
    high_c = await db.risk_scores.count_documents({"risk_category": "High Risk"})
    med_c = await db.risk_scores.count_documents({"risk_category": "Medium Risk"})
    safe_c = await db.risk_scores.count_documents({"risk_category": "Safe"})
    return {"high_risk_students": high_risk,
            "statistics": {"total_students": total, "high_risk": high_c,
                           "medium_risk": med_c, "safe": safe_c}}

# ============== DEMO SEED ==============

@api_router.post("/demo/seed")
async def seed():
    departments = ["Computer Science", "Electrical", "Mechanical", "Civil", "Electronics"]
    ids = []
    for i in range(100):
        dept = random.choice(departments)
        sem = random.randint(1, 8)
        user = User(email=f"student{i+1}@university.edu", name=f"Student {i+1}",
                    role="student", department=dept, semester=sem,
                    student_id=f"STU{100000+i}")
        doc = user.model_dump()
        doc['created_at'] = doc['created_at'].isoformat()
        doc['password'] = pwd_context.hash("password123")
        if not await db.users.find_one({"email": user.email}):
            await db.users.insert_one(doc)
        await db.academic_records.replace_one({"student_id": user.id}, {
            "id": str(uuid.uuid4()), "student_id": user.id, "semester": sem,
            "attendance_percentage": random.uniform(50, 98),
            "internal_marks": random.uniform(40, 95),
            "assignment_delay_count": random.randint(0, 8),
            "gpa": random.uniform(4.5, 9.5),
            "backlogs": random.randint(0, 3)
        }, upsert=True)
        for day in range(7):
            await db.behavior_logs.insert_one({
                "id": str(uuid.uuid4()), "student_id": user.id,
                "date": f"2024-01-{15+day:02d}",
                "lms_login_count": random.randint(0, 8),
                "study_hours": random.uniform(0, 10),
                "assignments_submitted": random.randint(0, 3)
            })
        await db.emotional_surveys.replace_one({"student_id": user.id}, {
            "id": str(uuid.uuid4()), "student_id": user.id, "week": "2024-W03",
            "stress_level": random.randint(1, 5),
            "sleep_hours": random.uniform(4, 9),
            "motivation_level": random.randint(1, 5)
        }, upsert=True)
        for _ in range(random.randint(1, 5)):
            await db.peer_connections.insert_one({
                "student_id": user.id,
                "peer_id": f"STU{random.randint(100000, 100099)}"
            })
        ids.append(user.id)

    if not await db.users.find_one({"email": "faculty@university.edu"}):
        fac = User(email="faculty@university.edu", name="Prof. Johnson",
                   role="faculty", department="Computer Science")
        doc = fac.model_dump()
        doc['created_at'] = doc['created_at'].isoformat()
        doc['password'] = pwd_context.hash("faculty123")
        await db.users.insert_one(doc)

    calc = 0
    for sid in ids:
        try:
            await calculate_student_risk(sid)
            calc += 1
        except:
            pass

    return {"message": "Demo data seeded!", "students": len(ids), "risks_calculated": calc}

# ============== APP SETUP ==============

app.include_router(api_router)
app.add_middleware(CORSMiddleware, allow_credentials=True,
                   allow_origins=["http://localhost:3000"],
                   allow_methods=["*"], allow_headers=["*"])

@app.on_event("shutdown")
async def shutdown():
    client.close()