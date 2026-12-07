const { exec } = require("child_process");
app.get("/ping", (req, res) => {
  const host = req.query.host;                        // EXPECT cmdi
  exec("ping -c1 " + host, (e, out) => res.send(out));
});
