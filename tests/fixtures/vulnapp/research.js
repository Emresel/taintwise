const needle = require("needle");
const swig = require("swig");

swig.setDefaults({ autoescape: false });

app.get("/research", (req, res) => {
  const url = req.query.url + req.query.symbol;
  needle.get(url, (err, r, body) => res.end(body));
});

app.post("/profile", (req, res) => {
  const pattern = /([0-9]+)+\#/;
  res.json({ ok: pattern.test(req.body.bankRouting) });
});

app.use(session({
  secret: process.env.SESSION_SECRET,
  store: new Store({ client }),
  resave: false
  // cookie: { secure: true }
}));
