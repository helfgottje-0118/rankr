from flask import request, Flask
app = Flask(__name__)
import sqlite3
@app.route("/u")
def u():
    conn = sqlite3.connect("x.db"); cur = conn.cursor()
    name = request.args.get("name")                  # EXPECT sqli
    cur.execute("SELECT * FROM users WHERE name = '%s'" % name)
    return str(cur.fetchall())
