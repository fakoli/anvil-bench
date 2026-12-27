"""Score approved task descriptions with Anvil's deterministic rules, without a second state store."""
import json
import sys
from datetime import datetime, timezone

from anvil.planning.scoring import Task, score_task

now = datetime.now(timezone.utc)
scores = {}
for fields in json.load(sys.stdin):
    task = Task(**fields, feature_id="F001", created_at=now, updated_at=now)
    scores[task.id] = score_task(task).model_dump()
json.dump(scores, sys.stdout)
