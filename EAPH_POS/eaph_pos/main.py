import os
from datetime import datetime, timedelta
from typing import Optional, List
from fastapi import FastAPI, Depends, HTTPException, status, Request, Form, Cookie
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from sqlalchemy import create_engine, Column, Integer, String, Float, ForeignKey, DateTime, Boolean, Text
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session, relationship
from passlib.context import CryptContext
from jose import JWTError, jwt
from pydantic import BaseModel

# --- CONFIGURATION ---
SECRET_KEY = os.getenv("SECRET_KEY", "super_secret_key_change_this_for_prod")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 600

# Database URL: Use Render's DATABASE_URL or fallback to local SQLite
SQLALCHEMY_DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./eaph_pos.db")
# Fix for Render's postgres url starting with postgres:// instead of postgresql://
if SQLALCHEMY_DATABASE_URL.startswith("postgres://"):
    SQLALCHEMY_DATABASE_URL = SQLALCHEMY_DATABASE_URL.replace("postgres://", "postgresql://", 1)

# --- DATABASE SETUP ---
engine = create_engine(
    SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False} if "sqlite" in SQLALCHEMY_DATABASE_URL else {}
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# --- MODELS ---
class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)
    password_hash = Column(String)
    role = Column(String, default="cashier")
    is_active = Column(Boolean, default=True)

class Product(Base):
    __tablename__ = "products"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, index=True)
    sku = Column(String, unique=True, index=True)
    category = Column(String, index=True)
    price = Column(Float)  # Retail
    wholesale_price = Column(Float)
    quantity = Column(Integer, default=0)
    reorder_level = Column(Integer, default=10)
    unit = Column(String, default="pcs")

class Sale(Base):
    __tablename__ = "sales"
    id = Column(Integer, primary_key=True, index=True)
    invoice_number = Column(String, unique=True, index=True)
    total = Column(Float)
    payment_method = Column(String)
    created_at = Column(DateTime, default=datetime.utcnow)
    items = relationship("SaleItem", back_populates="sale")

class SaleItem(Base):
    __tablename__ = "sale_items"
    id = Column(Integer, primary_key=True, index=True)
    sale_id = Column(Integer, ForeignKey("sales.id"))
    product_name = Column(String) 
    quantity = Column(Integer)
    unit_price = Column(Float)
    subtotal = Column(Float)
    sale = relationship("Sale", back_populates="items")

Base.metadata.create_all(bind=engine)

# --- SECURITY ---
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)

def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

# --- APP SETUP ---
app = FastAPI(title="EAPH POS")
templates = Jinja2Templates(directory="templates")

# Dependency
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# Dependency: Get Current User from Cookie (for Web UI)
async def get_current_user_from_cookie(request: Request, db: Session = Depends(get_db)):
    token = request.cookies.get("access_token")
    if not token:
        return None
    try:
        scheme, _, param = token.partition(" ")
        payload = jwt.decode(param, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None: return None
    except JWTError:
        return None
    
    user = db.query(User).filter(User.username == username).first()
    return user

# Middleware-like check for protected routes
async def login_required(request: Request, db: Session = Depends(get_db)):
    user = await get_current_user_from_cookie(request, db)
    if not user:
        raise HTTPException(status_code=302, headers={"Location": "/login"})
    return user

# --- ROUTES: AUTH ---

@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    return templates.TemplateResponse("login.html", {"request": request})

@app.post("/login")
async def login_submit(request: Request, username: str = Form(...), password: str = Form(...), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == username).first()
    if not user or not verify_password(password, user.password_hash):
        return templates.TemplateResponse("login.html", {"request": request, "error": "Invalid credentials"})
    
    access_token = create_access_token(data={"sub": user.username})
    response = RedirectResponse(url="/", status_code=302)
    response.set_cookie(key="access_token", value=f"Bearer {access_token}", httponly=True)
    return response

@app.get("/logout")
async def logout():
    response = RedirectResponse(url="/login", status_code=302)
    response.delete_cookie("access_token")
    return response

# --- ROUTES: API (AJAX calls) ---

class CartItem(BaseModel):
    id: int
    qty: int
    price_mode: str  # 'retail' or 'wholesale'

class CheckoutData(BaseModel):
    items: List[CartItem]
    payment_method: str

@app.get("/api/products")
async def search_products(q: str = "", db: Session = Depends(get_db)):
    query = db.query(Product)
    if q:
        query = query.filter(Product.name.ilike(f"%{q}%") | Product.sku.ilike(f"%{q}%"))
    return query.limit(50).all()

@app.post("/api/checkout")
async def checkout(data: CheckoutData, db: Session = Depends(get_db), user: User = Depends(login_required)):
    # 1. Validate Stock & Calculate Total
    total = 0.0
    sale_items_data = []
    
    import secrets
    invoice = f"INV-{datetime.now().strftime('%Y%m%d')}-{secrets.token_hex(3).upper()}"

    for item in data.items:
        product = db.query(Product).filter(Product.id == item.id).first()
        if not product:
            raise HTTPException(status_code=400, detail=f"Product ID {item.id} not found")
        if product.quantity < item.qty:
            raise HTTPException(status_code=400, detail=f"Insufficient stock for {product.name}")
        
        price = product.price if item.price_mode == 'retail' else product.wholesale_price
        subtotal = price * item.qty
        total += subtotal
        
        # Deduct Stock
        product.quantity -= item.qty
        
        sale_items_data.append(SaleItem(
            product_name=product.name,
            quantity=item.qty,
            unit_price=price,
            subtotal=subtotal
        ))

    # 2. Create Sale
    new_sale = Sale(
        invoice_number=invoice,
        total=total,
        payment_method=data.payment_method,
        items=sale_items_data
    )
    db.add(new_sale)
    db.commit()
    db.refresh(new_sale)
    
    return {"status": "success", "invoice": invoice, "sale_id": new_sale.id}

# --- ROUTES: VIEWS ---

@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request, user: User = Depends(login_required)):
    return templates.TemplateResponse("pos.html", {"request": request, "user": user})

@app.get("/products", response_class=HTMLResponse)
async def products_view(request: Request, db: Session = Depends(get_db), user: User = Depends(login_required)):
    products = db.query(Product).order_by(Product.name).all()
    return templates.TemplateResponse("products.html", {"request": request, "products": products, "user": user})

@app.get("/sales", response_class=HTMLResponse)
async def sales_view(request: Request, db: Session = Depends(get_db), user: User = Depends(login_required)):
    sales = db.query(Sale).order_by(Sale.created_at.desc()).limit(100).all()
    return templates.TemplateResponse("sales.html", {"request": request, "sales": sales, "user": user})

@app.get("/receipt/{sale_id}", response_class=HTMLResponse)
async def receipt_view(request: Request, sale_id: int, db: Session = Depends(get_db)):
    sale = db.query(Sale).filter(Sale.id == sale_id).first()
    if not sale:
        raise HTTPException(status_code=404, detail="Sale not found")
    return templates.TemplateResponse("receipt.html", {"request": request, "sale": sale})

# --- INIT DATA ---
@app.on_event("startup")
async def startup_event():
    db = SessionLocal()
    # Create Admin if not exists
    if not db.query(User).filter(User.username == "admin").first():
        admin = User(username="admin", password_hash=get_password_hash("admin123"), role="admin")
        db.add(admin)
        db.commit()
    db.close()