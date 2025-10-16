# app.py
# =============================================================================
# FastAPI + SQLAlchemy + JWT - VERSÃO COM PERSISTÊNCIA DE CAMADAS
# =============================================================================

import os
import sys
import re
from datetime import datetime, timedelta
from typing import Optional, List

from fastapi import FastAPI, Depends, HTTPException, status, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse

from sqlalchemy import String, Integer, DateTime, func, select, Text, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, declarative_base, relationship
from sqlalchemy.ext.asyncio import (
    create_async_engine,
    async_sessionmaker,
    AsyncSession,
)

from passlib.context import CryptContext
from jose import jwt, JWTError

# =============================================================================
# Configurações de Ambiente (Sem alterações)
# =============================================================================

DATABASE_URL_RAW = os.getenv("DATABASE_URL", "").strip()
if not DATABASE_URL_RAW:
    raise RuntimeError("A variável de ambiente DATABASE_URL não foi definida.")

JWT_SECRET = os.getenv("JWT_SECRET", "super-secret-key-change-me")
JWT_ALG = "HS256"
JWT_EXPIRES_MIN = int(os.getenv("JWT_EXPIRES_MIN", "360"))

INIT_ADMIN = os.getenv("INIT_ADMIN", "true").lower() == "true"
INIT_ADMIN_USER = os.getenv("INIT_ADMIN_USER", "admin")
INIT_ADMIN_PASS = os.getenv("INIT_ADMIN_PASS", "123")

# =============================================================================
# Normalização de DATABASE_URL para asyncpg (Sem alterações)
# =============================================================================

u = urlparse(DATABASE_URL_RAW)
scheme = u.scheme or "postgresql"
if scheme == "postgresql":
    scheme = "postgresql+asyncpg"
elif scheme.startswith("postgresql+") and "asyncpg" not in scheme:
    scheme = "postgresql+asyncpg"

host = (u.hostname or "")
is_external = "." in host

qs = dict(parse_qsl(u.query or "", keep_blank_values=True))
qs.pop("sslmode", None)
qs.pop("ssl", None)

if is_external:
    qs["ssl"] = "true"

DATABASE_URL = urlunparse(u._replace(scheme=scheme, query=urlencode(qs)))

# =============================================================================
# Banco de Dados (SQLAlchemy 2.0 assíncrono)
# =============================================================================

Base = declarative_base()

# --- NOVO MODELO: Layer ---
# Esta classe representa a tabela 'layers' no banco de dados.
# É aqui que os dados geográficos de cada camada serão armazenados.
class Layer(Base):
    __tablename__ = "layers"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    type: Mapped[str] = mapped_column(String(50), default="vector")
    
    # Usamos 'Text' para armazenar o GeoJSON, que pode ser um texto longo.
    geojson_data: Mapped[str] = mapped_column(Text, nullable=False)
    
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    
    # Chave estrangeira para ligar a camada ao usuário que a criou.
    owner_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id"))
    
    # Cria uma relação para que possamos acessar o usuário a partir da camada.
    owner: Mapped["User"] = relationship(back_populates="layers")

# --- MODELO User MODIFICADO ---
class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    username: Mapped[str] = mapped_column(String(150), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    
    # Adicionamos a relação inversa: a partir de um usuário, podemos ver todas as suas camadas.
    layers: Mapped[List["Layer"]] = relationship(back_populates="owner", cascade="all, delete-orphan")


engine_kwargs = dict(echo=False, pool_pre_ping=True)
if is_external:
    engine_kwargs["connect_args"] = {"ssl": True}

engine = create_async_engine(DATABASE_URL, **engine_kwargs)
SessionLocal = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
pwd_ctx = CryptContext(schemes=["bcrypt"], deprecated="auto")

# =============================================================================
# Utilidades de Autenticação (Sem alterações)
# =============================================================================

def hash_password(password: str) -> str:
    return pwd_ctx.hash(password)

def verify_password(password: str, password_hash: str) -> bool:
    return pwd_ctx.verify(password, password_hash)

def create_access_token(sub: str) -> str:
    expire = datetime.utcnow() + timedelta(minutes=JWT_EXPIRES_MIN)
    payload = {"sub": sub, "exp": expire}
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALG)

def decode_access_token(token: str) -> str:
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALG])
        sub: str = payload.get("sub")
        if sub is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token inválido (sem sub).")
        return sub
    except JWTError as e:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=f"Token inválido: {str(e)}")

# =============================================================================
# Schemas (Pydantic)
# =============================================================================

# --- Schemas de Usuário (Sem grandes alterações) ---
class LoginIn(BaseModel):
    username: str
    password: str

class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"

class MeOut(BaseModel):
    id: int
    username: str
    created_at: datetime

# --- NOVOS Schemas para Camadas (Layers) ---
# Usamos schemas para validar os dados que entram e saem da nossa API.

class LayerBase(BaseModel):
    name: str
    type: str = "vector"
    geojson_data: str

class LayerCreate(LayerBase):
    # Não precisa de nada extra para criar, herda tudo de LayerBase.
    pass

class LayerOut(LayerBase):
    # Para retornar uma camada, incluímos também seu ID e data de criação.
    id: int
    created_at: datetime
    owner_id: int

    class Config:
        orm_mode = True # Permite que o Pydantic leia dados de objetos SQLAlchemy.

# =============================================================================
# App FastAPI (Sem alterações)
# =============================================================================

app = FastAPI(title="TerraSRF API", version="1.1.0", description="API para autenticação e persistência de dados GIS.")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# =============================================================================
# Startup / Shutdown (Sem alterações)
# =============================================================================

@app.on_event("startup")
async def startup() -> None:
    async with engine.begin() as conn:
        # Agora ele criará a tabela 'users' E a nova tabela 'layers'.
        await conn.run_sync(Base.metadata.create_all)
    if INIT_ADMIN:
        async with SessionLocal() as session:
            res = await session.execute(select(User).where(User.username == INIT_ADMIN_USER))
            user = res.scalar_one_or_none()
            if not user:
                user = User(username=INIT_ADMIN_USER, password_hash=hash_password(INIT_ADMIN_PASS))
                session.add(user)
                await session.commit()
                print(f"[startup] Usuário admin criado: {INIT_ADMIN_USER}/{INIT_ADMIN_PASS}", file=sys.stderr)
            else:
                print("[startup] Usuário admin já existe; pulando criação.", file=sys.stderr)

# =============================================================================
# Dependências
# =============================================================================

async def get_db() -> AsyncSession:
    async with SessionLocal() as session:
        yield session

# --- NOVA DEPENDÊNCIA: get_current_user ---
# Esta função crucial verifica o token enviado em cada requisição
# e retorna o objeto do usuário logado. Vamos usá-la para proteger as rotas.
async def get_current_user(request: Request, db: AsyncSession = Depends(get_db)) -> User:
    auth_header = request.headers.get("authorization")
    if not auth_header or not auth_header.lower().startswith("bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Header Authorization ausente ou mal formatado.")
    
    token = auth_header.split(" ", 1)[1].strip()
    username = decode_access_token(token)
    
    res = await db.execute(select(User).where(User.username == username))
    user = res.scalar_one_or_none()
    
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Usuário do token não encontrado.")
        
    return user

# =============================================================================
# Rotas
# =============================================================================

# --- Rotas de Status e Autenticação (Atualizadas) ---

@app.get("/health", tags=["Status"])
async def health():
    return {"status": "ok"}

@app.post("/auth/login", response_model=TokenOut, tags=["Autenticação"])
async def login(body: LoginIn, db: AsyncSession = Depends(get_db)):
    res = await db.execute(select(User).where(User.username == body.username))
    user = res.scalar_one_or_none()

    if not user or not verify_password(body.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Usuário ou senha inválidos."
        )
    
    token = create_access_token(sub=user.username)
    return TokenOut(access_token=token)


@app.get("/users/me", response_model=MeOut, tags=["Autenticação"])
async def read_users_me(current_user: User = Depends(get_current_user)):
    # Agora esta rota usa a nova dependência, ficando mais limpa e segura.
    return current_user

# --- NOVAS ROTAS: API de Camadas (Layers) ---

@app.post("/api/layers/", response_model=LayerOut, status_code=status.HTTP_201_CREATED, tags=["Camadas"])
async def create_layer(
    layer: LayerCreate, 
    db: AsyncSession = Depends(get_db), 
    current_user: User = Depends(get_current_user)
):
    """
    Cria uma nova camada no banco de dados, associada ao usuário logado.
    """
    # Cria um objeto Layer do SQLAlchemy com os dados recebidos e o ID do usuário.
    db_layer = Layer(**layer.model_dump(), owner_id=current_user.id)
    db.add(db_layer)
    await db.commit()
    await db.refresh(db_layer)
    return db_layer

@app.get("/api/layers/", response_model=List[LayerOut], tags=["Camadas"])
async def get_user_layers(
    db: AsyncSession = Depends(get_db), 
    current_user: User = Depends(get_current_user)
):
    """
    Retorna todas as camadas que pertencem ao usuário logado.
    """
    # Graças à relação que criamos, isso é muito simples.
    # Mas para ser explícito com async, faremos a query.
    res = await db.execute(select(Layer).where(Layer.owner_id == current_user.id))
    layers = res.scalars().all()
    return layers

# Você pode adicionar rotas para ATUALIZAR (PUT) e DELETAR (DELETE) uma camada aqui no futuro.

@app.get("/", tags=["Status"])
async def root():
    return {"message": "API TerraSRF no ar. Use /docs para ver a documentação interativa."}

# =============================================================================
# Execução local (Sem alterações)
# =============================================================================
if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="0.0.0.0", port=int(os.getenv("PORT", "8000")), reload=True)