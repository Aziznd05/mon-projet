const express = require('express');
const session = require('express-session');
const bcrypt = require('bcrypt');
const bodyParser = require('body-parser');
const fs = require('fs');
const path = require('path');

const app = express();
const DATA_DIR = path.join(__dirname, 'data');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const PATIENTS_FILE = path.join(DATA_DIR, 'patients.json');

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR);

function readJSON(file) {
  if (!fs.existsSync(file)) return [];
  const txt = fs.readFileSync(file, 'utf8') || '[]';
  try { return JSON.parse(txt); } catch(e) { return []; }
}
function writeJSON(file, data) {
  fs.writeFileSync(file, JSON.stringify(data, null, 2));
}

app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));
app.use(session({ secret: 'dev_secret_change', resave: false, saveUninitialized: false }));
app.use(express.static(path.join(__dirname, 'public')));

function requireAuth(req, res, next) {
  if (req.session && req.session.user) return next();
  return res.status(401).json({ error: 'Unauthorized' });
}

app.post('/register', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Missing fields' });
  const users = readJSON(USERS_FILE);
  if (users.find(u => u.username === username)) return res.status(400).json({ error: 'User exists' });
  const hash = await bcrypt.hash(password, 10);
  users.push({ username, hash });
  writeJSON(USERS_FILE, users);
  req.session.user = { username };
  res.json({ ok: true });
});

app.post('/login', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Missing fields' });
  const users = readJSON(USERS_FILE);
  const user = users.find(u => u.username === username);
  if (!user) return res.status(401).json({ error: 'Invalid credentials' });
  const match = await bcrypt.compare(password, user.hash);
  if (!match) return res.status(401).json({ error: 'Invalid credentials' });
  req.session.user = { username };
  res.json({ ok: true });
});

app.get('/logout', (req, res) => {
  req.session.destroy(() => res.redirect('/login.html'));
});

app.get('/api/patients', requireAuth, (req, res) => {
  const patients = readJSON(PATIENTS_FILE);
  res.json(patients);
});

app.post('/api/patients', requireAuth, (req, res) => {
  const { nom, prenom, telephone, specialite, mail } = req.body;
  if (!nom || !prenom) return res.status(400).json({ error: 'nom/prenom required' });
  const patients = readJSON(PATIENTS_FILE);
  const id = Date.now().toString() + Math.random().toString(36).slice(2, 8);
  const p = { id, nom, prenom, telephone, specialite, mail };
  patients.push(p);
  writeJSON(PATIENTS_FILE, patients);
  res.json(p);
});

app.put('/api/patients/:id', requireAuth, (req, res) => {
  const id = req.params.id;
  const patients = readJSON(PATIENTS_FILE);
  const i = patients.findIndex(x => x.id === id);
  if (i === -1) return res.status(404).json({ error: 'Not found' });
  const { nom, prenom, telephone, specialite, mail } = req.body;
  patients[i] = Object.assign(patients[i], { nom, prenom, telephone, specialite, mail });
  writeJSON(PATIENTS_FILE, patients);
  res.json(patients[i]);
});

app.delete('/api/patients/:id', requireAuth, (req, res) => {
  const id = req.params.id;
  let patients = readJSON(PATIENTS_FILE);
  const before = patients.length;
  patients = patients.filter(p => p.id !== id);
  if (patients.length === before) return res.status(404).json({ error: 'Not found' });
  writeJSON(PATIENTS_FILE, patients);
  res.json({ ok: true });
});

app.get('/', (req, res) => res.redirect('/login.html'));

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`Server running on port ${port}`));
