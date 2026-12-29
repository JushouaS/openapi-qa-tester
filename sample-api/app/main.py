from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth import create_access_token, get_current_user, hash_password, verify_password
from app.database import Base, engine, get_db
from app.models import Item, User
from app.schemas import (
    AdminStatsOut,
    HealthOut,
    ItemCreate,
    ItemOut,
    TokenOut,
    UserCreate,
    UserLogin,
    UserOut,
)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(
    title="Sample Notes & Tasks API",
    version="0.1.0",
    description="Owned local test API for defensive OpenAPI contract and authorization QA.",
    lifespan=lifespan,
)


@app.get("/health", response_model=HealthOut, tags=["system"])
def health() -> HealthOut:
    return HealthOut(status="ok")


@app.post(
    "/auth/register",
    response_model=UserOut,
    status_code=status.HTTP_201_CREATED,
    responses={409: {"description": "Username already exists"}},
    tags=["auth"],
)
def register(payload: UserCreate, db: Session = Depends(get_db)) -> User:
    existing = db.scalar(select(User).where(User.username == payload.username))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username already exists",
        )

    user = User(
        username=payload.username,
        password_hash=hash_password(payload.password),
        role="user",
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@app.post(
    "/auth/login",
    response_model=TokenOut,
    responses={401: {"description": "Invalid username or password"}},
    tags=["auth"],
)
def login(payload: UserLogin, db: Session = Depends(get_db)) -> TokenOut:
    user = db.scalar(select(User).where(User.username == payload.username))
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = create_access_token(user)
    return TokenOut(access_token=token)


@app.get(
    "/items",
    response_model=list[ItemOut],
    responses={401: {"description": "Unauthorized"}},
    tags=["items"],
)
def list_items(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[Item]:
    return list(
        db.scalars(
            select(Item).where(Item.owner_id == current_user.id).order_by(Item.id.asc())
        ).all()
    )


@app.post(
    "/items",
    response_model=ItemOut,
    status_code=status.HTTP_201_CREATED,
    responses={401: {"description": "Unauthorized"}},
    tags=["items"],
)
def create_item(
    payload: ItemCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Item:
    item = Item(
        title=payload.title,
        description=payload.description,
        completed=payload.completed,
        owner_id=current_user.id,
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    return item


@app.get(
    "/items/{item_id}",
    response_model=ItemOut,
    responses={
        401: {"description": "Unauthorized"},
        404: {"description": "Item not found"},
    },
    tags=["items"],
)
def get_item(
    item_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Item:
    item = db.scalar(select(Item).where(Item.id == item_id))
    if item is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Item not found")

    # DEMO BUG: missing owner check
    _ = current_user
    return item


@app.delete(
    "/items/{item_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        401: {"description": "Unauthorized"},
        403: {"description": "Not authorized to delete this item"},
        404: {"description": "Item not found"},
    },
    tags=["items"],
)
def delete_item(
    item_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    item = db.scalar(select(Item).where(Item.id == item_id))
    if item is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Item not found")
    if item.owner_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to delete this item",
        )
    db.delete(item)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@app.get(
    "/admin/stats",
    response_model=AdminStatsOut,
    responses={
        401: {"description": "Unauthorized"},
        403: {"description": "Admin role required"},
    },
    tags=["admin"],
)
def admin_stats(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AdminStatsOut:
    # DEMO BUG: checks auth but not role
    _ = current_user
    total_users = db.scalar(select(func.count(User.id))) or 0
    total_items = db.scalar(select(func.count(Item.id))) or 0
    completed_items = (
        db.scalar(select(func.count(Item.id)).where(Item.completed.is_(True))) or 0
    )
    return AdminStatsOut(
        total_users=total_users,
        total_items=total_items,
        completed_items=completed_items,
    )
