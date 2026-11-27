import sys
sys.path.insert(0, '.')
from database.connection import SessionLocal
from sqlalchemy import text

db = SessionLocal()

# Delete emails with IDs 16 and 17
db.execute(text("DELETE FROM attachments WHERE email_id IN (16, 17)"))
db.execute(text("DELETE FROM urls WHERE email_id IN (16, 17)"))
db.execute(text("DELETE FROM emails WHERE id IN (16, 17)"))
db.commit()

print("Deleted emails 16 and 17")

# Verify deletion
result = db.execute(text("SELECT COUNT(*) FROM emails WHERE id >= 16"))
count = result.scalar()
print(f"Emails with ID >= 16: {count}")

db.close()