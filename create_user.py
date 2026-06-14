import asyncio, uuid, bcrypt
from db import get_db

async def main():
    email = "admin@helpdesk.local"
    password = "Admin1234!"

    password_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode()
    user_id = str(uuid.uuid4())

    db = await get_db()
    await db.execute(
        "INSERT INTO users (id, email, password_hash, role) VALUES (?, ?, ?, ?)",
        (user_id, email, password_hash, "admin"),
    )
    await db.commit()
    await db.close()
    print(f"Utworzono użytkownika: {email} / {password}")

asyncio.run(main())