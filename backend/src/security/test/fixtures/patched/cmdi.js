const { execFile } = require("child_process");
app.get("/ping", (req, res) => {
  const host = req.query.host;
  execFile("ping", ["-c1", host], (e, out) => res.send(out));   // no shell
});
