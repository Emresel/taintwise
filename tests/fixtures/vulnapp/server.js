// Intentionally vulnerable sample for taintwise tests. Do not deploy.
const express = require("express");
const { exec } = require("child_process");
const fs = require("fs");
const jwt = require("jsonwebtoken");
const app = express();

app.get("/search", async (req, res) => {
  const rows = await db.query(`SELECT * FROM items WHERE name = '${req.query.q}'`);
  res.json(rows);
});

app.get("/convert", (req, res) => {
  exec(`convert ${req.query.file} out.png`, () => res.send("done"));
});

app.get("/download", (req, res) => {
  fs.readFile(`./uploads/${req.query.name}`, (err, data) => res.send(data));
});

app.post("/login", (req, res) => {
  const token = jwt.sign({ id: req.body.id }, "secret123");
  const claims = jwt.decode(req.body.token);
  res.json({ token, claims });
});

app.post("/users", async (req, res) => {
  const user = await User.create(req.body);
  res.json(user);
});

app.get("/out", (req, res) => res.redirect(req.query.to));

app.post("/api/users/find", async (req, res) => {
  res.json(await Users.findOne(req.body));
});

function show(msg) {
  document.getElementById("out").innerHTML = msg;
}

const resetToken = Math.random().toString(36).slice(2);
