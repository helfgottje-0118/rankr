from flask import request
import subprocess, html
def ok():
    name = request.args.get("name")
    n = int(request.args.get("count"))                          # numeric cast
    cur.execute("SELECT * FROM t WHERE n = ?", (n,))            # parameterised
    subprocess.run(["grep", name, "file.txt"])                 # no shell=True
    return html.escape(name)
