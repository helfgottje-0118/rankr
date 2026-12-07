app.get("/u", (req, res) => {
  const id = parseInt(req.query.id, 10);                        // numeric
  db.query("SELECT * FROM t WHERE id = ?", [id]);               // parameterised
  res.json({ ok: true });                                       // json, not html
});
const re = /foo/; re.exec(someString);                          // regex .exec, not child_process
