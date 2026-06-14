import asyncio
from db import get_db

async def main():
    db = await get_db()
    async with db.execute("SELECT id, email, role FROM users") as cursor:
        rows = await cursor.fetchall()
    await db.close()
    if rows:
        for r in rows:
            print(dict(r))
    else:
        print("Baza pusta – brak użytkowników!")

asyncio.run(main())