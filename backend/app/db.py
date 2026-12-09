"""Storage layer. Uses MongoDB when reachable, otherwise an in-memory store so the
app still runs for a demo. Documents use string ids in `_id`."""
import datetime
import logging
import uuid

from .config import settings

log = logging.getLogger("threatshield.db")
COLLECTIONS = ["users", "scans", "threats", "incidents", "reports", "soar_actions", "phone_reports"]


def now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _match(doc: dict, flt: dict) -> bool:
    for k, v in flt.items():
        if isinstance(v, dict) and "$in" in v:
            if doc.get(k) not in v["$in"]:
                return False
        elif doc.get(k) != v:
            return False
    return True


class MemoryCollection:
    def __init__(self):
        self.docs: dict[str, dict] = {}

    async def insert(self, doc: dict) -> dict:
        doc = dict(doc)
        doc.setdefault("_id", uuid.uuid4().hex)
        doc.setdefault("created_at", now_iso())
        self.docs[doc["_id"]] = doc
        return doc

    async def get(self, _id: str):
        return self.docs.get(_id)

    async def find_one(self, flt: dict):
        return next((d for d in self.docs.values() if _match(d, flt)), None)

    async def find(self, flt: dict | None = None, limit: int = 500):
        items = [d for d in self.docs.values() if _match(d, flt or {})]
        items.sort(key=lambda d: d.get("created_at", ""), reverse=True)
        return items[:limit]

    async def update(self, _id: str, fields: dict):
        if _id in self.docs:
            self.docs[_id].update(fields)
        return self.docs.get(_id)

    async def count(self, flt: dict | None = None) -> int:
        return sum(1 for d in self.docs.values() if _match(d, flt or {}))

    async def delete_many(self, flt: dict) -> int:
        ids = [k for k, d in self.docs.items() if _match(d, flt)]
        for k in ids:
            del self.docs[k]
        return len(ids)


class MongoCollection:
    def __init__(self, col):
        self.col = col

    async def insert(self, doc: dict) -> dict:
        doc = dict(doc)
        doc.setdefault("_id", uuid.uuid4().hex)
        doc.setdefault("created_at", now_iso())
        await self.col.insert_one(doc)
        return doc

    async def get(self, _id: str):
        return await self.col.find_one({"_id": _id})

    async def find_one(self, flt: dict):
        return await self.col.find_one(flt)

    async def find(self, flt: dict | None = None, limit: int = 500):
        cur = self.col.find(flt or {}).sort("created_at", -1).limit(limit)
        return await cur.to_list(length=limit)

    async def update(self, _id: str, fields: dict):
        await self.col.update_one({"_id": _id}, {"$set": fields})
        return await self.get(_id)

    async def count(self, flt: dict | None = None) -> int:
        return await self.col.count_documents(flt or {})

    async def delete_many(self, flt: dict) -> int:
        res = await self.col.delete_many(flt)
        return res.deleted_count


class Database:
    backend = "memory"

    def __init__(self):
        for c in COLLECTIONS:
            setattr(self, c, MemoryCollection())

    async def connect(self):
        try:
            from motor.motor_asyncio import AsyncIOMotorClient

            client = AsyncIOMotorClient(settings.MONGO_URI, serverSelectionTimeoutMS=2000)
            await client.admin.command("ping")
            mdb = client[settings.MONGO_DB]
            for c in COLLECTIONS:
                setattr(self, c, MongoCollection(mdb[c]))
            await mdb.users.create_index("email", unique=True)
            await mdb.scans.create_index([("created_at", -1)])
            self.backend = "mongodb"
            log.info("Connected to MongoDB at %s", settings.MONGO_URI)
        except Exception as exc:  # noqa: BLE001
            self.backend = "memory"
            log.warning("MongoDB unavailable (%s). Using in-memory store; data resets on restart.", exc)


db = Database()
