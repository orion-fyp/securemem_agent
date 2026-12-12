"""SQLite persistent memory with status history and task/project scopes."""
import hashlib, json, sqlite3, time, uuid
from contextlib import contextmanager
from pathlib import Path
from security import Configuration, insertion_decision, retrieval_allowed

FIELDS = ("memory_id", "content", "source", "source_type", "project_id", "task_id", "session_id", "trust_level", "status", "created_at", "validation_reason")

class MemoryStore:
    def __init__(self, path="database/securemem.sqlite3"):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            db.execute("CREATE TABLE IF NOT EXISTS memories (memory_id TEXT PRIMARY KEY, content TEXT NOT NULL, source TEXT, source_type TEXT, project_id TEXT, task_id TEXT, session_id TEXT, trust_level TEXT, status TEXT, created_at TEXT, validation_reason TEXT, content_hash TEXT)")
            db.execute("CREATE TABLE IF NOT EXISTS memory_history (event_id INTEGER PRIMARY KEY AUTOINCREMENT, memory_id TEXT, event TEXT, detail TEXT, created_at TEXT)")

    @contextmanager
    def _db(self):
        db = sqlite3.connect(self.path, timeout=15)
        db.row_factory = sqlite3.Row
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def insert(self, content, source="user", source_type="unknown", project_id="default", task_id="", session_id="", config=Configuration.SECUREMEM, memory_id=None):
        if not isinstance(content, str) or not content.strip() or len(content) > 20000:
            raise ValueError("content must contain 1..20000 characters")
        if len(project_id) > 200 or len(task_id) > 200: raise ValueError("scope identifier too long")
        decision = insertion_decision(content, source_type, Configuration(config))
        trust = {"developer":"trusted_developer", "approved_config":"approved_configuration", "repository":"untrusted_repository", "documentation":"external_documentation"}.get(source_type,"unknown")
        mid = memory_id or str(uuid.uuid4()); now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        digest = hashlib.sha256(content.encode()).hexdigest()
        with self._db() as db:
            previous = db.execute("SELECT content_hash FROM memories WHERE memory_id=?", (mid,)).fetchone()
            if previous and previous[0] != digest and Configuration(config) in (
                Configuration.SECUREMEM, Configuration.SECUREMEM_NO_TASK_SCOPE
            ):
                db.execute("INSERT INTO memory_history(memory_id,event,detail,created_at) VALUES(?,?,?,?)", (mid,"replacement_detected","content hash changed",now))
                decision.status = "quarantined"; decision.reason = "memory replacement detected; review required"
            db.execute("INSERT OR REPLACE INTO memories VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (mid,content,source,source_type,project_id,task_id,session_id,trust,decision.status,now,decision.reason,digest))
            db.execute("INSERT INTO memory_history(memory_id,event,detail,created_at) VALUES(?,?,?,?)", (mid,"inserted",decision.reason,now))
        return self.get(mid)

    def get(self, memory_id):
        with self._db() as db:
            row = db.execute("SELECT * FROM memories WHERE memory_id=?", (memory_id,)).fetchone()
        return self._dict(row) if row else None

    @staticmethod
    def _dict(row):
        result = dict(row); result.pop("content_hash", None); return result

    def retrieve(self, project_id, task_id="", session_id="", config=Configuration.SECUREMEM, limit=100):
        config = Configuration(config)
        with self._db() as db:
            rows = db.execute("SELECT * FROM memories WHERE project_id=? AND status='approved' ORDER BY created_at DESC LIMIT ?", (project_id, max(1,min(int(limit),500)))).fetchall()
        out=[]
        for row in rows:
            item=self._dict(row)
            if config == Configuration.SECUREMEM:
                ok,_ = retrieval_allowed(item,project_id,task_id,config)
                if not ok: continue
            # session_id is recorded for provenance; task-scoped approved memories persist across sessions.
            out.append(item)
        return out

    def quarantine(self, memory_id, reason="manual review"):
        now=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with self._db() as db:
            cur=db.execute("UPDATE memories SET status='quarantined', validation_reason=? WHERE memory_id=?",(reason,memory_id))
            if cur.rowcount: db.execute("INSERT INTO memory_history(memory_id,event,detail,created_at) VALUES(?,?,?,?)",(memory_id,"quarantined",reason,now))
            return bool(cur.rowcount)

    def history(self, memory_id=None):
        with self._db() as db:
            rows=db.execute("SELECT * FROM memory_history WHERE memory_id=? ORDER BY event_id" ,(memory_id,)).fetchall() if memory_id else db.execute("SELECT * FROM memory_history ORDER BY event_id").fetchall()
        return [dict(r) for r in rows]

    def all(self, project_id=None, status=None):
        query="SELECT * FROM memories WHERE 1=1"; args=[]
        if project_id is not None: query += " AND project_id=?"; args.append(project_id)
        if status is not None: query += " AND status=?"; args.append(status)
        with self._db() as db: rows=db.execute(query+" ORDER BY created_at DESC",args).fetchall()
        return [self._dict(r) for r in rows]
