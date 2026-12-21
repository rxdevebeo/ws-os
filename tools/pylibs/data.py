# SQLAlchemy 2 (ORM, SQLite), pydantic, orjson, msgspec.
import orjson, msgspec
from pydantic import BaseModel
from sqlalchemy import create_engine, String, select
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, Session
class Base(DeclarativeBase): pass
class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(50))
eng = create_engine("sqlite:///sa.db")
Base.metadata.create_all(eng)
with Session(eng) as s:
    s.add_all([User(name=f"u{i}") for i in range(1000)]); s.commit()
    rows = s.scalars(select(User).where(User.id < 100)).all()
class U(BaseModel):
    id: int
    name: str
us = [U(id=r.id, name=r.name) for r in rows]
blob = orjson.dumps([u.model_dump() for u in us])
class M(msgspec.Struct):
    id: int
    name: str
print(len(msgspec.json.decode(blob, type=list[M])))
