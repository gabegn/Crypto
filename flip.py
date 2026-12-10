import sqlite3

db = sqlite3.connect("data/messenger.db")

# newest message
msg_id, ciphertext = db.execute(
    "SELECT id, ciphertext FROM messages ORDER BY rowid DESC LIMIT 1"
).fetchone()

flipped = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]  # flip lowest bit of byte 0

db.execute("UPDATE messages SET ciphertext = ? WHERE id = ?", (flipped, msg_id))
db.commit()
db.close()

print("before:", ciphertext.hex())
print("after: ", flipped.hex())