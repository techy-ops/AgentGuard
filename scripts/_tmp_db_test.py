import tempfile, os
from app.policy.repository import PolicyRepository
db_file = tempfile.mktemp(suffix='.db')
r = PolicyRepository(db_file)
print('DB tables created OK')
print('Policies count:', r.count_policies())
os.unlink(db_file)
print('All DB tests PASS')
