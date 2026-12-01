// Safe counterpart: nothing here should be reported.
const express = require("express");
const { execFile } = require("child_process");
const app = express();

app.get("/search", async (req, res) => {
  const rows = await db.query("SELECT * FROM items WHERE name = $1", [String(req.query.q)]);
  res.json(rows);
});

app.get("/thumb", (req, res) => {
  execFile("convert", ["--", "in.png", "out.png"], () => res.send("done"));
});

function show(msg) {
  document.getElementById("out").textContent = msg;
}

const token = require("crypto").randomBytes(32).toString("hex");
