from flask import request, Flask
app = Flask(__name__)
import sqlite3
@app.route("/u")
def u():
    conn = sqlite3.connect("x.db"); cur = conn.cursor()
    name = request.args.get("name")
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))   # parameterised
    return str(cur.fetchall())
