import json
import uuid
from pathlib import Path
from qdrant_client import QdrantClient, models

COLLECTION = "advisories_minilm_v1"
REVISION = "1110a243fdf4706b3f48f1d95db1a4f5529b4d41"


def load_model():
    from sentence_transformers import SentenceTransformer
    local = Path(".depsignal/model")
    if (local / "model.safetensors").exists():
        return SentenceTransformer(str(local), device="cpu", local_files_only=True)
    return SentenceTransformer("sentence-transformers/all-MiniLM-L6-v2",
                               revision=REVISION, device="cpu")


def chunks(row):
    data = json.loads(row["payload"])
    summary = " ".join((data.get("summary") or "").split())
    names = sorted({a["package"]["name"] for a in json.loads(row["affected"]) if a.get("package")})
    header = " ".join(names) + " " + summary
    words = (data.get("description") or data.get("details") or "").split()
    for start in range(0, max(1, len(words)), 90):
        text = (header + " " + " ".join(words[start:start+110])).strip()
        if text:
            yield text
        if start + 110 >= len(words):
            break


class Index:
    def __init__(self, engine, path=".depsignal/qdrant", model=None):
        self.engine = engine
        self.model = model
        self.client = QdrantClient(path=str(path))
        if not self.client.collection_exists(COLLECTION):
            self.client.create_collection(COLLECTION, vectors_config=models.VectorParams(
                size=384, distance=models.Distance.COSINE))
        with engine.begin() as conn:
            conn.exec_driver_sql("""CREATE VIRTUAL TABLE IF NOT EXISTS passages USING fts5(
                point UNINDEXED, source UNINDEXED, advisory UNINDEXED, digest UNINDEXED, body)""")

    def embed(self, texts):
        if self.model is None:
            self.model = load_model()
        return self.model.encode(texts, normalize_embeddings=True, show_progress_bar=False).tolist()

    def points(self):
        offset = None
        while True:
            page, offset = self.client.scroll(COLLECTION, offset=offset, limit=256,
                                               with_vectors=False, with_payload=False)
            yield from (p.id for p in page)
            if offset is None:
                break

    def refresh(self):
        # Content-addressed points allow reconciliation after either store fails.
        vectors = set(self.points())
        with self.engine.begin() as conn:
            sql = conn.exec_driver_sql
            indexed = {r.point for r in sql("SELECT point FROM passages")}
            wanted = {}
            for row in sql("SELECT * FROM records WHERE withdrawn IS NULL").mappings():
                key = row["source"], row["id"], row["content_hash"]
                for n, body in enumerate(chunks(row)):
                    point = str(uuid.uuid5(uuid.NAMESPACE_URL, json.dumps([*key, n])))
                    wanted[point] = (*key, body)
            missing = sorted(wanted.keys() - vectors)
            for start in range(0, len(missing), 32):
                ids = missing[start:start+32]
                embeddings = self.embed([wanted[p][-1] for p in ids])
                self.client.upsert(COLLECTION, [
                    models.PointStruct(id=p, vector=v)
                    for p, v in zip(ids, embeddings, strict=True)], wait=True)
            obsolete = vectors - wanted.keys()
            if obsolete:
                self.client.delete(COLLECTION, points_selector=list(obsolete), wait=True)
            for p in indexed - wanted.keys():
                sql("DELETE FROM passages WHERE point=?", (p,))
            additions = [(p, *wanted[p]) for p in wanted.keys() - indexed]
            if additions:
                sql("INSERT INTO passages VALUES(?,?,?,?,?)", additions)
        return dict(embedded=len(missing), removed=len(obsolete), total=len(wanted))
