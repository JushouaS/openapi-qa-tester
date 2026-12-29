from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.models import Item, User
from seed import seed_database


def _auth_header(client: TestClient, username: str, password: str) -> dict[str, str]:
    resp = client.post(
        "/auth/login",
        json={"username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_health_and_openapi(client: TestClient) -> None:
    health_resp = client.get("/health")
    assert health_resp.status_code == 200
    assert health_resp.json() == {"status": "ok"}

    openapi_resp = client.get("/openapi.json")
    assert openapi_resp.status_code == 200
    spec = openapi_resp.json()
    assert spec["openapi"].startswith("3.")
    expected_paths = {
        "/health",
        "/auth/register",
        "/auth/login",
        "/items",
        "/items/{item_id}",
        "/admin/stats",
    }
    assert expected_paths.issubset(set(spec["paths"].keys()))


def test_register_login_and_auth_enforcement(client: TestClient) -> None:
    reg_resp = client.post(
        "/auth/register",
        json={"username": "charlie", "password": "charlie-pass"},
    )
    assert reg_resp.status_code == 201
    body = reg_resp.json()
    assert body["username"] == "charlie"
    assert body["role"] == "user"

    dup_resp = client.post(
        "/auth/register",
        json={"username": "charlie", "password": "charlie-pass"},
    )
    assert dup_resp.status_code == 409

    bad_login = client.post(
        "/auth/login",
        json={"username": "charlie", "password": "wrong-password"},
    )
    assert bad_login.status_code == 401

    assert client.get("/items").status_code == 401
    assert client.get("/admin/stats").status_code == 401
    assert (
        client.get("/items", headers={"Authorization": "Bearer invalid.token.here"}).status_code
        == 401
    )


def test_items_scoping_and_delete_owner_check(
    client: TestClient, db_session: Session
) -> None:
    seed_database(db_session)
    alice_headers = _auth_header(client, "alice", settings.seed_alice_password)
    bob_headers = _auth_header(client, "bob", settings.seed_bob_password)

    create_resp = client.post(
        "/items",
        json={"title": "Alice secret task", "description": "Only for Alice"},
        headers=alice_headers,
    )
    assert create_resp.status_code == 201
    created_id = create_resp.json()["id"]

    alice_items = client.get("/items", headers=alice_headers)
    assert alice_items.status_code == 200
    assert any(item["id"] == created_id for item in alice_items.json())

    bob_items = client.get("/items", headers=bob_headers)
    assert bob_items.status_code == 200
    assert all(item["id"] != created_id for item in bob_items.json())

    # DELETE properly enforces ownership (403 for non-owner, 204 for owner)
    bob_delete = client.delete(f"/items/{created_id}", headers=bob_headers)
    assert bob_delete.status_code == 403

    alice_delete = client.delete(f"/items/{created_id}", headers=alice_headers)
    assert alice_delete.status_code == 204

    missing_delete = client.delete(f"/items/{created_id}", headers=alice_headers)
    assert missing_delete.status_code == 404


def test_intentional_demo_bugs_are_reproducible(
    client: TestClient, db_session: Session
) -> None:
    seed_database(db_session)
    alice_headers = _auth_header(client, "alice", settings.seed_alice_password)
    bob_headers = _auth_header(client, "bob", settings.seed_bob_password)

    alice_items = client.get("/items", headers=alice_headers).json()
    alice_item_id = alice_items[0]["id"]

    # DEMO BUG: GET /items/{item_id} misses owner check (Bob can read Alice's item)
    bob_get = client.get(f"/items/{alice_item_id}", headers=bob_headers)
    assert bob_get.status_code == 200
    assert bob_get.json()["id"] == alice_item_id

    # Nonexistent item still returns 404
    assert client.get("/items/999999", headers=bob_headers).status_code == 404

    # DEMO BUG: GET /admin/stats checks auth but not role (non-admin Alice gets 200)
    alice_stats = client.get("/admin/stats", headers=alice_headers)
    assert alice_stats.status_code == 200
    stats = alice_stats.json()
    assert stats["total_users"] == 3
    assert stats["total_items"] >= 2


def test_seed_script_is_idempotent(db_session: Session) -> None:
    first = seed_database(db_session)
    second = seed_database(db_session)

    assert set(first.keys()) == {"alice", "bob", "admin"}
    assert set(second.keys()) == {"alice", "bob", "admin"}
    assert second["alice"].role == "user"
    assert second["bob"].role == "user"
    assert second["admin"].role == "admin"

    user_count = db_session.scalar(select(func.count(User.id)))
    item_count = db_session.scalar(select(func.count(Item.id)))
    assert user_count == 3
    assert item_count == 2
