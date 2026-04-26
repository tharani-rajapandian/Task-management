/**
 * ╔══════════════════════════════════════════════════════╗
 * ║         TASKFLOW — Backend API Server                ║
 * ║         Node.js + Express + WebSockets               ║
 * ╚══════════════════════════════════════════════════════╝
 *
 * Single-file backend for the TaskFlow Task Management App.
 * No database required — data stored in memory.
 *
 * Run:  node server.js
 * Port: 3000
 */

const express = require('express');
const http = require('http');
const WebSocket = require('ws');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const path = require('path');
const cors=require('cors');

const app = express();
const server = http.createServer(app);

// ─── WebSocket Server ─────────────────────────────────────────────────────────
const wss = new WebSocket.Server({ server });

// ─── Config ───────────────────────────────────────────────────────────────────
const PORT = 3000;
const JWT_SECRET = 'taskflow-super-secret-key-2024'; // In production: use env var
const TOKEN_EXPIRY = '24h';

// ─── In-Memory Stores ─────────────────────────────────────────────────────────
// Users: { id, username, email, passwordHash, createdAt }
const users = [];

// Tasks: { id, userId, title, description, status, priority, dueDate, createdAt, updatedAt }
const tasks = [];

// ─── Middleware ───────────────────────────────────────────────────────────────
app.use(express.json());
app.use(cors());

// CORS — allow frontend served from any origin (important for dev)
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  if (req.method === 'OPTIONS') return res.sendStatus(200);
  next();
});

// Serve the frontend HTML file
app.use(express.static(path.join(__dirname)));

// ─── Helpers ──────────────────────────────────────────────────────────────────

/** Generate a unique ID */
function uid() {
  return crypto.randomBytes(8).toString('hex');
}

/** Hash a password using SHA-256 (simple; use bcrypt in production) */
function hashPassword(password) {
  return crypto.createHash('sha256').update(password + JWT_SECRET).digest('hex');
}

/** Middleware: verify JWT and attach user to request */
function authenticate(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Missing or invalid token' });
  }

  const token = authHeader.slice(7);
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = users.find(u => u.id === decoded.userId);
    if (!user) return res.status(401).json({ error: 'User not found' });
    req.user = user;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Token expired or invalid' });
  }
}

/** Broadcast a message to all connected WebSocket clients */
function broadcast(data) {
  const msg = JSON.stringify(data);
  wss.clients.forEach(client => {
    if (client.readyState === WebSocket.OPEN) {
      client.send(msg);
    }
  });
}

// ─── WebSocket Handler ────────────────────────────────────────────────────────
wss.on('connection', (ws) => {
  console.log('🔌 WebSocket client connected');

  ws.on('close', () => {
    console.log('🔌 WebSocket client disconnected');
  });

  // Send a welcome ping
  ws.send(JSON.stringify({ type: 'connected', message: 'Real-time updates active' }));
});

// ─── Auth Routes ──────────────────────────────────────────────────────────────

/**
 * POST /register
 * Body: { username, email, password }
 */
app.post('/register', (req, res) => {
  const { username, email, password } = req.body;

  // Validation
  if (!username || !email || !password) {
    return res.status(400).json({ error: 'All fields are required' });
  }
  if (password.length < 6) {
    return res.status(400).json({ error: 'Password must be at least 6 characters' });
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ error: 'Invalid email format' });
  }

  // Check for duplicates
  if (users.find(u => u.email === email)) {
    return res.status(409).json({ error: 'Email already registered' });
  }
  if (users.find(u => u.username === username)) {
    return res.status(409).json({ error: 'Username already taken' });
  }

  // Create user
  const user = {
    id: uid(),
    username: username.trim(),
    email: email.toLowerCase().trim(),
    passwordHash: hashPassword(password),
    createdAt: new Date().toISOString(),
  };
  users.push(user);

  // Issue token
  const token = jwt.sign({ userId: user.id }, JWT_SECRET, { expiresIn: TOKEN_EXPIRY });

  console.log(`✅ New user registered: ${user.username}`);
  res.status(201).json({
    message: 'Registration successful',
    token,
    user: { id: user.id, username: user.username, email: user.email },
  });
});

/**
 * POST /login
 * Body: { email, password }
 */
app.post('/login', (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password are required' });
  }

  const user = users.find(u => u.email === email.toLowerCase().trim());
  if (!user || user.passwordHash !== hashPassword(password)) {
    return res.status(401).json({ error: 'Invalid email or password' });
  }

  const token = jwt.sign({ userId: user.id }, JWT_SECRET, { expiresIn: TOKEN_EXPIRY });

  console.log(`🔑 User logged in: ${user.username}`);
  res.json({
    message: 'Login successful',
    token,
    user: { id: user.id, username: user.username, email: user.email },
  });
});

/**
 * GET /me — Get current user info
 */
app.get('/me', authenticate, (req, res) => {
  const { id, username, email, createdAt } = req.user;
  res.json({ id, username, email, createdAt });
});

// ─── Task Routes ──────────────────────────────────────────────────────────────

/**
 * GET /tasks
 * Returns all tasks for the logged-in user
 * Query params: ?status=todo|in-progress|done  ?priority=low|medium|high
 */
app.get('/tasks', authenticate, (req, res) => {
  let userTasks = tasks.filter(t => t.userId === req.user.id);

  // Optional filtering
  const { status, priority } = req.query;
  if (status) userTasks = userTasks.filter(t => t.status === status);
  if (priority) userTasks = userTasks.filter(t => t.priority === priority);

  // Sort: by due date ascending, then by creation date
  userTasks.sort((a, b) => {
    if (a.dueDate && b.dueDate) return new Date(a.dueDate) - new Date(b.dueDate);
    if (a.dueDate) return -1;
    if (b.dueDate) return 1;
    return new Date(b.createdAt) - new Date(a.createdAt);
  });

  res.json({ tasks: userTasks, count: userTasks.length });
});

/**
 * POST /tasks
 * Body: { title, description, status, priority, dueDate }
 */
app.post('/tasks', authenticate, (req, res) => {
  const { title, description = '', status = 'todo', priority = 'medium', dueDate = null } = req.body;

  if (!title || title.trim().length === 0) {
    return res.status(400).json({ error: 'Task title is required' });
  }

  const validStatuses = ['todo', 'in-progress', 'done'];
  const validPriorities = ['low', 'medium', 'high'];

  if (!validStatuses.includes(status)) {
    return res.status(400).json({ error: 'Invalid status value' });
  }
  if (!validPriorities.includes(priority)) {
    return res.status(400).json({ error: 'Invalid priority value' });
  }

  const task = {
    id: uid(),
    userId: req.user.id,
    title: title.trim(),
    description: description.trim(),
    status,
    priority,
    dueDate: dueDate || null,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };

  tasks.push(task);

  // Broadcast real-time update to all WS clients
  broadcast({ type: 'task:created', task });

  console.log(`📝 Task created: "${task.title}" by ${req.user.username}`);
  res.status(201).json({ message: 'Task created', task });
});

/**
 * PUT /tasks/:id
 * Body: { title, description, status, priority, dueDate }
 */
app.put('/tasks/:id', authenticate, (req, res) => {
  const taskIndex = tasks.findIndex(t => t.id === req.params.id && t.userId === req.user.id);

  if (taskIndex === -1) {
    return res.status(404).json({ error: 'Task not found' });
  }

  const { title, description, status, priority, dueDate } = req.body;
  const existing = tasks[taskIndex];

  const validStatuses = ['todo', 'in-progress', 'done'];
  const validPriorities = ['low', 'medium', 'high'];

  if (status && !validStatuses.includes(status)) {
    return res.status(400).json({ error: 'Invalid status value' });
  }
  if (priority && !validPriorities.includes(priority)) {
    return res.status(400).json({ error: 'Invalid priority value' });
  }

  // Merge updates
  const updatedTask = {
    ...existing,
    title: title !== undefined ? title.trim() : existing.title,
    description: description !== undefined ? description.trim() : existing.description,
    status: status || existing.status,
    priority: priority || existing.priority,
    dueDate: dueDate !== undefined ? dueDate : existing.dueDate,
    updatedAt: new Date().toISOString(),
  };

  tasks[taskIndex] = updatedTask;

  // Broadcast real-time update
  broadcast({ type: 'task:updated', task: updatedTask });

  console.log(`✏️  Task updated: "${updatedTask.title}" by ${req.user.username}`);
  res.json({ message: 'Task updated', task: updatedTask });
});

/**
 * DELETE /tasks/:id
 */
app.delete('/tasks/:id', authenticate, (req, res) => {
  const taskIndex = tasks.findIndex(t => t.id === req.params.id && t.userId === req.user.id);

  if (taskIndex === -1) {
    return res.status(404).json({ error: 'Task not found' });
  }

  const [deleted] = tasks.splice(taskIndex, 1);

  // Broadcast real-time update
  broadcast({ type: 'task:deleted', taskId: deleted.id });

  console.log(`🗑️  Task deleted: "${deleted.title}" by ${req.user.username}`);
  res.json({ message: 'Task deleted', taskId: deleted.id });
});

// ─── Stats Route ──────────────────────────────────────────────────────────────

/**
 * GET /stats — Task statistics for the dashboard
 */
app.get('/stats', authenticate, (req, res) => {
  const userTasks = tasks.filter(t => t.userId === req.user.id);
  const now = new Date();

  res.json({
    total: userTasks.length,
    todo: userTasks.filter(t => t.status === 'todo').length,
    inProgress: userTasks.filter(t => t.status === 'in-progress').length,
    done: userTasks.filter(t => t.status === 'done').length,
    overdue: userTasks.filter(t =>
      t.dueDate && new Date(t.dueDate) < now && t.status !== 'done'
    ).length,
  });
});

// ─── 404 Handler ──────────────────────────────────────────────────────────────
app.use((req, res) => {
  res.status(404).json({ error: `Route ${req.method} ${req.path} not found` });
});

// ─── Start Server ─────────────────────────────────────────────────────────────
server.listen(PORT, () => {
  console.log(`
╔══════════════════════════════════════════╗
║   🚀 TaskFlow Server Running             ║
║   http://localhost:${PORT}               ║
║   WebSocket: ws://localhost:${PORT}       ║
╚══════════════════════════════════════════╝
  `);
});