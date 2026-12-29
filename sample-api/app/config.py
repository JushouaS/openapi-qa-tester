from dataclasses import dataclass
import os


@dataclass(frozen=True)
class Settings:
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///./data/sample_api.db")
    jwt_secret_key: str = os.getenv(
        "JWT_SECRET_KEY", "dev-only-local-jwt-secret-key-change-me-32b"
    )
    jwt_algorithm: str = os.getenv("JWT_ALGORITHM", "HS256")
    jwt_expire_minutes: int = int(os.getenv("JWT_EXPIRE_MINUTES", "60"))
    seed_alice_password: str = os.getenv("SEED_ALICE_PASSWORD", "alice-test-pass")
    seed_bob_password: str = os.getenv("SEED_BOB_PASSWORD", "bob-test-pass")
    seed_admin_password: str = os.getenv("SEED_ADMIN_PASSWORD", "admin-test-pass")


settings = Settings()
