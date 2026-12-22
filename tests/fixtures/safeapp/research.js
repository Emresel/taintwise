const needle = require("needle");
const swig = require("swig");

swig.setDefaults({ autoescape: true });

app.get("/research", (req, res) => {
  const symbol = encodeURIComponent(req.query.symbol);
  needle.get("https://quotes.example.com/" + symbol, (err, r, body) => res.json(body));
});

app.post("/profile", (req, res) => {
  const pattern = /^([0-9]+)#$/;
  const words = /^(?:[a-z]+ )+$/;
  res.json({ ok: pattern.test(req.body.bankRouting) && words.test(req.body.name) });
});

app.use(session({
  secret: process.env.SESSION_SECRET,
  store: new Store({ client }),
  cookie: { secure: true, httpOnly: true, sameSite: "lax", maxAge: 3600000 }
}));
app.use(session({ ...sessionOptions }));
