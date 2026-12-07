"""SQLAlchemy engine and schema initialization."""

from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from app.core.config import settings


class Base(DeclarativeBase):
    pass


database_path = Path(settings.database_url.removeprefix("sqlite:///"))
if settings.database_url.startswith("sqlite:///"):
    database_path.parent.mkdir(parents=True, exist_ok=True)

engine = create_engine(settings.database_url, connect_args={"check_same_thread": False})
@event.listens_for(engine, "connect")
def _enable_sqlite_foreign_keys(dbapi_connection, _connection_record) -> None:
    dbapi_connection.execute("PRAGMA foreign_keys=ON")
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def initialize_database() -> None:
    """Create the minimal Day 1 schema. This runs during application startup."""
    from app.db import models  # noqa: F401 - registers metadata before create_all

    Base.metadata.create_all(bind=engine)
