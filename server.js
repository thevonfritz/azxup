const http     = require('http');
const fs       = require('fs');
const path     = require('path');
const crypto   = require('crypto');
const { DatabaseSync } = require('node:sqlite');

const PORT     = parseInt(process.env.PORT) || 3000;
const DATA_DIR = path.join(__dirname, 'data');
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

// ── SQLite setup ──────────────────────────────────────────────
const db = new DatabaseSync(path.join(DATA_DIR, 'azxup.db'));

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id           TEXT PRIMARY KEY,
    username     TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    salt         TEXT NOT NULL,
    created_at   TEXT DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS workspaces (
    username   TEXT PRIMARY KEY,
    data       TEXT NOT NULL,
    updated_at TEXT DEFAULT (datetime('now'))
  );
`);

// ── Prepared statements ───────────────────────────────────────
const stmt = {
  findUser:     db.prepare('SELECT * FROM users WHERE username = ?'),
  insertUser:   db.prepare('INSERT INTO users (id, username, password_hash, salt) VALUES (?, ?, ?, ?)'),
  getWorkspace: db.prepare('SELECT data FROM workspaces WHERE username = ?'),
  setWorkspace: db.prepare(`
    INSERT INTO workspaces (username, data, updated_at)
    VALUES (?, ?, datetime('now'))
    ON CONFLICT(username) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at
  `),
};

// ── In-memory sessions: token → username ─────────────────────
const sessions = {};

// ── Helpers ───────────────────────────────────────────────────
function genId()    { return crypto.randomBytes(8).toString('hex'); }
function genToken() { return crypto.randomBytes(32).toString('hex'); }

function hashPassword(password, salt) {
  return new Promise((resolve, reject) =>
    crypto.pbkdf2(password, salt, 100000, 64, 'sha512', (err, key) =>
      err ? reject(err) : resolve(key.toString('hex'))));
}

function parseBody(req) {
  return new Promise(resolve => {
    let body = '';
    req.on('data', c => body += c);
    req.on('end', () => { try { resolve(JSON.parse(body)); } catch { resolve({}); } });
  });
}

function send(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
  });
  res.end(JSON.stringify(data));
}

function getUsername(req) {
  const auth = req.headers['authorization'] || '';
  return sessions[auth.replace('Bearer ', '').trim()] || null;
}

function defaultWorkspace() {
  const pid  = genId();
  const d    = off => new Date(Date.now() + off * 86400000).toISOString().split('T')[0];
  const now  = new Date().toISOString();
  return {
    projects: [{
      id: pid, name: 'Meu Primeiro Projeto', color: '#D4AF37',
      tasks: [
        { id: genId(), title: 'Criar landing page',        description: 'Hero section + CTA responsivo.',                priority: 'high', status: 'todo',       dueDate: d(6),  assignee: 'Ana',    tags: ['design'],   createdAt: now },
        { id: genId(), title: 'Configurar CI/CD',          description: 'Pipeline com GitHub Actions.',                  priority: 'med',  status: 'inprogress', dueDate: d(11), assignee: 'Carlos', tags: ['devops'],   createdAt: now },
        { id: genId(), title: 'Revisar endpoints da API',  description: 'Autenticação e validação REST.',                priority: 'low',  status: 'review',     dueDate: d(4),  assignee: 'João',   tags: ['backend'],  createdAt: now },
        { id: genId(), title: 'Deploy versão 1.0',         description: 'Primeira versão em produção.',                  priority: 'high', status: 'done',       dueDate: d(-1), assignee: 'Ana',    tags: ['release'],  createdAt: now },
      ],
      docs: [{ id: genId(), title: 'Arquitetura do Sistema', content: 'Visão geral:\n\n- Frontend: SPA Vanilla JS\n- Backend: Node.js\n- Storage: SQLite\n\nFluxo auth:\n1. POST /auth/login\n2. Token no localStorage\n3. Header Authorization', updatedAt: now }],
      notes: [{ id: genId(), content: 'Atualizar README antes do próximo deploy. Verificar variáveis de ambiente no servidor.', createdAt: now }],
    }],
    automations: [
      { id: genId(), name: 'Notificar ao concluir',  description: 'Quando tarefa for movida para "Concluído", registrar no log.',        trigger: 'task.status → done',       action: 'log.append(task)',    enabled: true  },
      { id: genId(), name: 'Alertar vencimento',     description: 'Quando data de vencimento passar, destacar tarefa com alerta.',        trigger: 'task.dueDate < today',     action: 'task.flag = overdue', enabled: true  },
      { id: genId(), name: 'Auto-atribuição',        description: 'Ao criar tarefa sem responsável, atribuir ao criador.',                trigger: 'task.created ∧ assignee=∅', action: 'assignee=currentUser', enabled: false },
    ],
  };
}

// ── HTTP Server ───────────────────────────────────────────────
const server = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') {
    res.writeHead(204, { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'Content-Type, Authorization', 'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS' });
    return res.end();
  }

  const url      = new URL(req.url, `http://localhost:${PORT}`);
  const pathname = url.pathname;

  // ── Static HTML ─────────────────────────────────────────────
  if (req.method === 'GET' && (pathname === '/' || pathname === '/azxup.html')) {
    try {
      const html = fs.readFileSync(path.join(__dirname, 'azxup.html'), 'utf8');
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(html);
    } catch {
      res.writeHead(404); return res.end('azxup.html não encontrado');
    }
  }

  // ── POST /auth/register ──────────────────────────────────────
  if (req.method === 'POST' && pathname === '/auth/register') {
    const { username, password } = await parseBody(req);
    if (!username?.trim() || !password)
      return send(res, 400, { error: 'Usuário e senha obrigatórios' });
    if (username.trim().length < 3)
      return send(res, 400, { error: 'Usuário deve ter ao menos 3 caracteres' });
    if (password.length < 3)
      return send(res, 400, { error: 'Senha deve ter ao menos 3 caracteres' });
    if (stmt.findUser.get(username.trim()))
      return send(res, 409, { error: 'Usuário já existe' });

    const salt = crypto.randomBytes(32).toString('hex');
    const hash = await hashPassword(password, salt);
    stmt.insertUser.run(genId(), username.trim(), hash, salt);
    stmt.setWorkspace.run(username.trim(), JSON.stringify(defaultWorkspace()));

    const token = genToken();
    sessions[token] = username.trim();
    return send(res, 201, { token, username: username.trim() });
  }

  // ── POST /auth/login ─────────────────────────────────────────
  if (req.method === 'POST' && pathname === '/auth/login') {
    const { username, password } = await parseBody(req);
    if (!username?.trim() || !password)
      return send(res, 400, { error: 'Usuário e senha obrigatórios' });

    const user = stmt.findUser.get(username.trim());
    if (!user) return send(res, 401, { error: 'Credenciais inválidas' });

    const hash = await hashPassword(password, user.salt);
    if (hash !== user.password_hash)
      return send(res, 401, { error: 'Credenciais inválidas' });

    const token = genToken();
    sessions[token] = user.username;
    return send(res, 200, { token, username: user.username });
  }

  // ── GET /workspace ───────────────────────────────────────────
  if (req.method === 'GET' && pathname === '/workspace') {
    const username = getUsername(req);
    if (!username) return send(res, 401, { error: 'Não autorizado' });
    const row = stmt.getWorkspace.get(username);
    const ws  = row ? JSON.parse(row.data) : defaultWorkspace();
    return send(res, 200, ws);
  }

  // ── PUT /workspace ───────────────────────────────────────────
  if (req.method === 'PUT' && pathname === '/workspace') {
    const username = getUsername(req);
    if (!username) return send(res, 401, { error: 'Não autorizado' });
    stmt.setWorkspace.run(username, JSON.stringify(await parseBody(req)));
    return send(res, 200, { ok: true });
  }

  send(res, 404, { error: 'Rota não encontrada' });
});

// ── Start ─────────────────────────────────────────────────────
server.listen(PORT, '0.0.0.0', () => {
  const os   = require('os');
  const nets = os.networkInterfaces();
  let localIp = 'SEU_IP';
  Object.values(nets).flat().forEach(n => { if (n.family === 'IPv4' && !n.internal) localIp = n.address; });
  console.log(`
  ╔══════════════════════════════════════╗
  ║  AZXUp está rodando!                 ║
  ╠══════════════════════════════════════╣
  ║  Local:   http://localhost:${PORT}       ║
  ║  Rede:    http://${localIp}:${PORT}   ║
  ╚══════════════════════════════════════╝
  Ctrl+C para parar.
  `);
});
