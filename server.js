const express = require('express');
const http    = require('http');
const WebSocket = require('ws');
const crypto  = require('crypto');
const path    = require('path');

const app    = express();
const server = http.createServer(app);
const wss    = new WebSocket.Server({ server });

app.use(express.json());

app.use(express.static(path.join(__dirname, 'public')));

// In-memory storage 
const users = new Map();  // userId → { publicKey (Buffer), ws, room }
const rooms = new Map();  // room   → Set of userIds
const logs  = [];

// REST: register user + public key
app.post('/register', (req, res) => {
  const { userId, publicKeyBase64 } = req.body;
  if (!userId || !publicKeyBase64)
    return res.status(400).json({ error: 'Missing userId or publicKeyBase64' });

  const publicKey = Buffer.from(publicKeyBase64, 'base64');
  // Allow re-registration (reconnect case)
  const existing = users.get(userId) || {};
  users.set(userId, { ...existing, publicKey });
  res.json({ status: 'ok', userId });
});

// REST: get another user's public key 
app.get('/publicKey/:userId', (req, res) => {
  const user = users.get(req.params.userId);
  if (!user) return res.status(404).json({ error: 'User not found' });
  res.json({ publicKey: user.publicKey.toString('base64') });
});

// REST: experiment logging 
app.post('/api/verification/log', (req, res) => {
  const { userId, method, timeTakenSeconds, success, timestamp } = req.body;
  if (!userId || !method) return res.status(400).json({ error: 'Invalid log data' });
  const entry = { userId, method, timeTakenSeconds, success, timestamp };
  logs.push(entry);
  console.log('VERIFICATION LOG:', entry);
  res.json({ status: 'ok' });
});

app.get('/api/verification/logs', (req, res) => res.json(logs));


// Angular fallback (
app.get('*', (req, res) => {
  if (!req.path.startsWith('/api') && !req.path.startsWith('/register') && !req.path.startsWith('/publicKey')) {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
  }
});

// WebSocket 
function broadcast(room, senderId, data) {
  const members = rooms.get(room) || new Set();
  for (const uid of members) {
    if (uid === senderId) continue;
    const user = users.get(uid);
    if (user?.ws?.readyState === WebSocket.OPEN) {
      user.ws.send(JSON.stringify(data));
    }
  }
}

wss.on('connection', (ws) => {
  let currentUserId = null;

  ws.on('message', (data) => {
    let msg;
    try { msg = JSON.parse(data); } catch {
      return ws.send(JSON.stringify({ type: 'error', message: 'Invalid JSON' }));
    }

    switch (msg.type) {

      // Authenticate
      case 'auth': {
        if (!msg.userId || !users.has(msg.userId))
          return ws.send(JSON.stringify({ type: 'error', message: 'User not registered. Call /register first.' }));
        currentUserId = msg.userId;
        users.get(currentUserId).ws = ws;
        ws.send(JSON.stringify({ type: 'auth_ok' }));
        break;
      }

      // Join room 
      case 'join_room': {
        if (!currentUserId) return;
        const room = msg.room;
        if (!rooms.has(room)) rooms.set(room, new Set());
        rooms.get(room).add(currentUserId);
        users.get(currentUserId).room = room;

        // Tell the new joiner who is already in the room
        const members = [...rooms.get(room)];
        ws.send(JSON.stringify({ type: 'room_members', members }));

        // Tell everyone else someone joined
        broadcast(room, currentUserId, { type: 'user_joined', userId: currentUserId });

        // Send any stored public keys to the new joiner so they can do key exchange
        for (const uid of rooms.get(room)) {
          if (uid === currentUserId) continue;
          const other = users.get(uid);
          if (other?.publicKey) {
            ws.send(JSON.stringify({
              type: 'public_key',
              from: uid,
              publicKey: other.publicKey.toString('base64')
            }));
          }
        }
        break;
      }

      // Broadcast public key to room 
      case 'broadcast_key': {
        if (!currentUserId) return;
        // Store updated key
        if (users.has(currentUserId)) {
          users.get(currentUserId).publicKey = Buffer.from(msg.publicKey, 'base64');
        }
        const room = msg.room || users.get(currentUserId)?.room;
        if (room) {
          broadcast(room, currentUserId, {
            type: 'public_key',
            from: currentUserId,
            publicKey: msg.publicKey
          });
        }
        break;
      }

      // Send encrypted message to room 
      case 'send': {
        if (!currentUserId) return;
        const room = msg.room || users.get(currentUserId)?.room;
        if (room) {
          broadcast(room, currentUserId, {
            type: 'message',
            from: currentUserId,
            ciphertext: msg.ciphertext
          });
        }
        break;
      }

      // Leave room 
      case 'leave_room': {
        if (!currentUserId) return;
        const room = msg.room || users.get(currentUserId)?.room;
        if (room && rooms.has(room)) {
          rooms.get(room).delete(currentUserId);
          broadcast(room, currentUserId, { type: 'user_left', userId: currentUserId });
        }
        break;
      }

      default:
        ws.send(JSON.stringify({ type: 'error', message: 'Unknown command' }));
    }
  });

  ws.on('close', () => {
    if (!currentUserId) return;
    const user = users.get(currentUserId);
    if (user) {
      user.ws = null;
      if (user.room && rooms.has(user.room)) {
        rooms.get(user.room).delete(currentUserId);
        broadcast(user.room, currentUserId, { type: 'user_left', userId: currentUserId });
      }
    }
  });
});

// Start 
const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));

// Thesis crypto endpoints 
const thesisCrypto = require('./crypto-thesis');


app.get('/api/benchmark', (req, res) => {
  const iterations = parseInt(req.query.iterations) || 50;
  const results = thesisCrypto.runTimingBenchmark(iterations);
  res.json(results);
});


app.post('/api/fingerprints', (req, res) => {
  const { publicKeyBase64 } = req.body;
  if (!publicKeyBase64) return res.status(400).json({ error: 'Missing publicKeyBase64' });
  const buf = Buffer.from(publicKeyBase64, 'base64');
  res.json(thesisCrypto.allFingerprints(buf));
});