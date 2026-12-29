"""Idempotent seed script for local sample-api test users and starter items."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth import hash_password
from app.config import settings
from app.database import Base, SessionLocal, engine
from app.models import Item, User


def seed_database(db: Session) -> dict[str, User]:
    seed_users = [
        ("alice", settings.seed_alice_password, "user"),
        ("bob", settings.seed_bob_password, "user"),
        ("admin", settings.seed_admin_password, "admin"),
    ]

    users_by_name: dict[str, User] = {}
    for username, password, role in seed_users:
        user = db.scalar(select(User).where(User.username == username))
        if user is None:
            user = User(
                username=username,
                password_hash=hash_password(password),
                role=role,
            )
            db.add(user)
            db.flush()
        users_by_name[username] = user

    starter_items = [
        ("alice", "Alice's private note", "Draft quarterly roadmap", False),
        ("bob", "Bob's task", "Review OpenAPI contract", True),
    ]
    for username, title, description, completed in starter_items:
        owner = users_by_name[username]
        existing_item = db.scalar(
            select(Item).where(Item.owner_id == owner.id, Item.title == title)
        )
        if existing_item is None:
            db.add(
                Item(
                    title=title,
                    description=description,
                    completed=completed,
                    owner_id=owner.id,
                )
            )

    db.commit()
    return users_by_name


def main() -> None:
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        users = seed_database(db)
        print(f"Seeded users: {', '.join(sorted(users.keys()))}")


if __name__ == "__main__":
    main()
