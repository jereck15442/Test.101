const express = require('express');
const cors = require('cors');
const path = require('path');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ─── In-Memory Stores ────────────────────────────────────────────────────────

let hazards = [
  {
    id: '1',
    schoolName: 'Lincoln Elementary',
    hazardType: 'Broken Crosswalk Light',
    severity: 5,
    location: {
      lat: 34.0522,
      lng: -118.2437,
      address: 'Lincoln Ave, Los Angeles',
    },
    reporterRole: 'Parent',
    status: 'Open',
    createdAt: new Date('2025-04-20T08:30:00Z').toISOString(),
  },
  {
    id: '2',
    schoolName: 'Jefferson Middle School',
    hazardType: 'Faded School Zone Sign',
    severity: 3,
    location: {
      lat: 34.0612,
      lng: -118.235,
      address: 'Jefferson Blvd, Los Angeles',
    },
    reporterRole: 'Teacher',
    status: 'In-Progress',
    createdAt: new Date('2025-04-22T09:15:00Z').toISOString(),
  },
  {
    id: '3',
    schoolName: 'Roosevelt High School',
    hazardType: 'Pothole',
    severity: 4,
    location: {
      lat: 34.048,
      lng: -118.26,
      address: 'Roosevelt Dr, Los Angeles',
    },
    reporterRole: 'Parent',
    status: 'Open',
    createdAt: new Date('2025-04-24T07:45:00Z').toISOString(),
  },
  {
    id: '4',
    schoolName: 'Lincoln Elementary',
    hazardType: 'Poor Lighting',
    severity: 2,
    location: {
      lat: 34.0522,
      lng: -118.2437,
      address: 'Lincoln Ave, Los Angeles',
    },
    reporterRole: 'Teacher',
    status: 'Resolved',
    createdAt: new Date('2025-04-18T10:00:00Z').toISOString(),
    updatedAt: new Date('2025-04-25T14:00:00Z').toISOString(),
  },
  {
    id: '5',
    schoolName: 'Washington Elementary',
    hazardType: 'Speeding',
    severity: 5,
    location: {
      lat: 34.055,
      lng: -118.25,
      address: 'Washington St, Los Angeles',
    },
    reporterRole: 'Parent',
    status: 'Open',
    createdAt: new Date('2025-04-26T06:30:00Z').toISOString(),
  },
];

// Registered admin accounts — keyed by username
let admins = {
  admin: {
    passwordHash: crypto.createHash('sha256').update('admin123').digest('hex'),
    name: 'Safety Admin',
    role: 'Super Admin',
    createdAt: new Date('2025-01-01T00:00:00Z').toISOString(),
  },
  officer: {
    passwordHash: crypto
      .createHash('sha256')
      .update('officer123')
      .digest('hex'),
    name: 'Field Officer',
    role: 'Safety Officer',
    createdAt: new Date('2025-01-01T00:00:00Z').toISOString(),
  },
};

// Active sessions: token → { username, name, role, createdAt }
const sessions = {};
let nextId = 6;

// ─── Helpers ─────────────────────────────────────────────────────────────────

function generateId() {
  return String(nextId++);
}
function generateToken() {
  return crypto.randomBytes(32).toString('hex');
}
function hashPassword(p) {
  return crypto.createHash('sha256').update(p).digest('hex');
}

function authMiddleware(req, res, next) {
  const token = (req.headers.authorization || '').replace('Bearer ', '').trim();
  if (!token || !sessions[token])
    return res
      .status(401)
      .json({ success: false, error: 'Unauthorized. Please log in.' });
  req.admin = sessions[token];
  next();
}

// Only Super Admin can perform certain actions
function superAdminMiddleware(req, res, next) {
  if (req.admin.role !== 'Super Admin')
    return res
      .status(403)
      .json({
        success: false,
        error: 'Forbidden. Super Admin access required.',
      });
  next();
}

function validateHazard(body) {
  const { schoolName, hazardType, severity, location, reporterRole } = body;
  const errors = [];
  if (!schoolName || typeof schoolName !== 'string')
    errors.push('schoolName is required.');
  if (!hazardType || typeof hazardType !== 'string')
    errors.push('hazardType is required.');
  if (severity === undefined || severity === null)
    errors.push('severity is required.');
  if (typeof severity !== 'number' || severity < 1 || severity > 5)
    errors.push('severity must be a number between 1 and 5.');
  if (
    !location ||
    typeof location.lat !== 'number' ||
    typeof location.lng !== 'number'
  )
    errors.push('location must include numeric lat and lng.');
  if (!reporterRole || !['Parent', 'Teacher'].includes(reporterRole))
    errors.push('reporterRole must be "Parent" or "Teacher".');
  return errors;
}

// ─── Auth Routes ─────────────────────────────────────────────────────────────

// POST /api/admin/register — Create a new admin account
app.post('/api/admin/register', (req, res) => {
  const { username, password, confirmPassword, name, role } = req.body;
  const errors = [];

  if (!username || typeof username !== 'string' || username.trim().length < 3)
    errors.push('Username must be at least 3 characters.');
  if (!/^[a-zA-Z0-9_]+$/.test(username))
    errors.push('Username may only contain letters, numbers, and underscores.');
  if (!password || password.length < 6)
    errors.push('Password must be at least 6 characters.');
  if (password !== confirmPassword) errors.push('Passwords do not match.');
  if (!name || typeof name !== 'string' || name.trim().length < 2)
    errors.push('Full name must be at least 2 characters.');
  if (!role || !['Super Admin', 'Safety Officer'].includes(role))
    errors.push('Role must be "Super Admin" or "Safety Officer".');

  if (errors.length) return res.status(400).json({ success: false, errors });

  const uname = username.trim().toLowerCase();
  if (admins[uname])
    return res
      .status(409)
      .json({ success: false, error: 'Username is already taken.' });

  admins[uname] = {
    passwordHash: hashPassword(password),
    name: name.trim(),
    role,
    createdAt: new Date().toISOString(),
  };

  return res.status(201).json({
    success: true,
    message: 'Account created successfully.',
    admin: { username: uname, name: name.trim(), role },
  });
});

// POST /api/admin/login
app.post('/api/admin/login', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password)
    return res
      .status(400)
      .json({ success: false, error: 'Username and password are required.' });
  const admin = admins[username.toLowerCase()];
  if (!admin || admin.passwordHash !== hashPassword(password))
    return res
      .status(401)
      .json({ success: false, error: 'Invalid username or password.' });
  const token = generateToken();
  sessions[token] = {
    username: username.toLowerCase(),
    name: admin.name,
    role: admin.role,
    createdAt: new Date().toISOString(),
  };
  return res
    .status(200)
    .json({
      success: true,
      token,
      admin: {
        username: username.toLowerCase(),
        name: admin.name,
        role: admin.role,
      },
    });
});

// POST /api/admin/logout
app.post('/api/admin/logout', authMiddleware, (req, res) => {
  const token = req.headers.authorization.replace('Bearer ', '').trim();
  delete sessions[token];
  return res.status(200).json({ success: true, message: 'Logged out.' });
});

// GET /api/admin/me
app.get('/api/admin/me', authMiddleware, (req, res) => {
  return res.status(200).json({ success: true, admin: req.admin });
});

// GET /api/admin/accounts — List all admin accounts (Super Admin only)
app.get(
  '/api/admin/accounts',
  authMiddleware,
  superAdminMiddleware,
  (req, res) => {
    const list = Object.entries(admins).map(([username, a]) => ({
      username,
      name: a.name,
      role: a.role,
      createdAt: a.createdAt,
    }));
    return res
      .status(200)
      .json({ success: true, count: list.length, data: list });
  }
);

// DELETE /api/admin/accounts/:username — Remove an account (Super Admin only, cannot self-delete)
app.delete(
  '/api/admin/accounts/:username',
  authMiddleware,
  superAdminMiddleware,
  (req, res) => {
    const target = req.params.username.toLowerCase();
    if (target === req.admin.username)
      return res
        .status(400)
        .json({ success: false, error: 'You cannot delete your own account.' });
    if (!admins[target])
      return res
        .status(404)
        .json({ success: false, error: 'Account not found.' });
    const deleted = admins[target];
    delete admins[target];
    // Invalidate any active sessions for this user
    Object.keys(sessions).forEach((t) => {
      if (sessions[t].username === target) delete sessions[t];
    });
    return res
      .status(200)
      .json({
        success: true,
        message: `Account "${target}" deleted.`,
        data: { username: target, name: deleted.name },
      });
  }
);

// ─── Stats Route ─────────────────────────────────────────────────────────────

app.get('/api/admin/stats', authMiddleware, (req, res) => {
  const total = hazards.length;
  const open = hazards.filter((h) => h.status === 'Open').length;
  const inProg = hazards.filter((h) => h.status === 'In-Progress').length;
  const resolved = hazards.filter((h) => h.status === 'Resolved').length;
  const bySeverity = [1, 2, 3, 4, 5].map((s) => ({
    severity: s,
    count: hazards.filter((h) => h.severity === s).length,
  }));
  const byType = {};
  hazards.forEach((h) => {
    byType[h.hazardType] = (byType[h.hazardType] || 0) + 1;
  });
  const bySchool = {};
  hazards.forEach((h) => {
    bySchool[h.schoolName] = (bySchool[h.schoolName] || 0) + 1;
  });
  const critical = hazards.filter(
    (h) => h.severity >= 4 && h.status === 'Open'
  );
  const resolutionRate = total > 0 ? Math.round((resolved / total) * 100) : 0;
  const totalAdmins = Object.keys(admins).length;
  return res
    .status(200)
    .json({
      success: true,
      data: {
        total,
        open,
        inProgress: inProg,
        resolved,
        resolutionRate,
        bySeverity,
        byType,
        bySchool,
        critical,
        totalAdmins,
      },
    });
});

// ─── Hazard Routes ────────────────────────────────────────────────────────────

app.post('/api/hazards', (req, res) => {
  const errors = validateHazard(req.body);
  if (errors.length) return res.status(400).json({ success: false, errors });
  const { schoolName, hazardType, severity, location, reporterRole } = req.body;
  const newHazard = {
    id: generateId(),
    schoolName: schoolName.trim(),
    hazardType: hazardType.trim(),
    severity,
    location: {
      lat: location.lat,
      lng: location.lng,
      address: location.address || null,
    },
    reporterRole,
    status: 'Open',
    createdAt: new Date().toISOString(),
  };
  hazards.push(newHazard);
  return res.status(201).json({ success: true, data: newHazard });
});

app.get('/api/hazards', (req, res) => {
  const { minSeverity, status } = req.query;
  let result = [...hazards];
  if (minSeverity !== undefined) {
    const min = parseInt(minSeverity, 10);
    if (isNaN(min) || min < 1 || min > 5)
      return res
        .status(400)
        .json({
          success: false,
          error: 'minSeverity must be between 1 and 5.',
        });
    result = result.filter((h) => h.severity >= min);
  }
  if (status) {
    if (!['Open', 'In-Progress', 'Resolved'].includes(status))
      return res
        .status(400)
        .json({
          success: false,
          error: 'status must be Open, In-Progress, or Resolved.',
        });
    result = result.filter((h) => h.status === status);
  }
  result.sort((a, b) => b.severity - a.severity);
  return res
    .status(200)
    .json({ success: true, count: result.length, data: result });
});

app.get('/api/hazards/:id', (req, res) => {
  const hazard = hazards.find((h) => h.id === req.params.id);
  if (!hazard)
    return res
      .status(404)
      .json({ success: false, error: 'Hazard report not found.' });
  return res.status(200).json({ success: true, data: hazard });
});

app.put('/api/hazards/:id', authMiddleware, (req, res) => {
  const index = hazards.findIndex((h) => h.id === req.params.id);
  if (index === -1)
    return res
      .status(404)
      .json({ success: false, error: 'Hazard report not found.' });
  const updates = {};
  for (const key of [
    'schoolName',
    'hazardType',
    'severity',
    'location',
    'reporterRole',
    'status',
  ]) {
    if (req.body[key] !== undefined) updates[key] = req.body[key];
  }
  if (
    updates.status &&
    !['Open', 'In-Progress', 'Resolved'].includes(updates.status)
  )
    return res
      .status(400)
      .json({
        success: false,
        error: 'status must be Open, In-Progress, or Resolved.',
      });
  if (
    updates.severity !== undefined &&
    (typeof updates.severity !== 'number' ||
      updates.severity < 1 ||
      updates.severity > 5)
  )
    return res
      .status(400)
      .json({
        success: false,
        error: 'severity must be a number between 1 and 5.',
      });
  hazards[index] = {
    ...hazards[index],
    ...updates,
    updatedAt: new Date().toISOString(),
  };
  return res.status(200).json({ success: true, data: hazards[index] });
});

app.delete('/api/hazards/:id', authMiddleware, (req, res) => {
  const index = hazards.findIndex((h) => h.id === req.params.id);
  if (index === -1)
    return res
      .status(404)
      .json({ success: false, error: 'Hazard report not found.' });
  const deleted = hazards.splice(index, 1)[0];
  return res
    .status(200)
    .json({ success: true, message: 'Hazard report deleted.', data: deleted });
});

app.use('/api/*', (req, res) =>
  res.status(404).json({ success: false, error: 'Route not found.' })
);
app.get('*', (req, res) =>
  res.sendFile(path.join(__dirname, 'public', 'index.html'))
);

app.listen(PORT, () =>
  console.log(`🚸 Child Road Safety API running on port ${PORT}`)
);
