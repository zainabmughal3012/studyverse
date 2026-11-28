import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { GoogleGenAI, Type } from '@google/genai';
import express from 'express';
import {
  type AuthedRequest,
  clearSessionCookie,
  createSession,
  hashPassword,
  requireAuth,
  resolveSessionFromRequest,
  setSessionCookie,
  verifyPassword,
} from './server/auth.ts';
import { ALLOWED_MODULES, db } from './server/db.ts';

const PORT = Number(process.env.PORT) || 3000;
const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '4mb' }));

// Ensure a consistent Demo Student account exists on first boot
function ensureDemoAccount() {
  const demoEmail = 'alex.rivera@studyverse.edu';
  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(demoEmail) as
    | { id: string }
    | undefined;
  if (!existing) {
    const demoId = 'demo-student-alex';
    const passwordHash = hashPassword(crypto.randomBytes(24).toString('hex'));
    db.prepare(
      'INSERT INTO users (id, email, name, major, bio, avatar_url, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
    ).run(
      demoId,
      demoEmail,
      'Alex Rivera',
      'Computer Science · Year 2',
      'Building calm study habits, exploring systems design, and protecting evening rest.',
      '/src/assets/images/studyverse_avatar_default_1795864665450.jpg',
      passwordHash,
      new Date().toISOString()
    );
  }
}
ensureDemoAccount();

app.get('/api/health', (_req, res) => {
  res.json({ ok: true, service: 'STUDYVERSE' });
});

// --- AUTHENTICATION ROUTES ---

app.post('/api/auth/register', (req, res) => {
  const { name, email, password, major } = req.body ?? {};
  if (typeof name !== 'string' || name.trim().length < 2 || name.trim().length > 80) {
    res.status(400).json({ error: 'Name must be between 2 and 80 characters.' });
    return;
  }
  if (typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
    res.status(400).json({ error: 'Please enter a valid email address.' });
    return;
  }
  if (typeof password !== 'string' || password.length < 8 || password.length > 128) {
    res.status(400).json({ error: 'Password must be at least 8 characters long.' });
    return;
  }

  const normalizedEmail = email.trim().toLowerCase();
  const exists = db.prepare('SELECT id FROM users WHERE email = ?').get(normalizedEmail);
  if (exists) {
    res.status(409).json({ error: 'An account with this email already exists.' });
    return;
  }

  const userId = `stu-${crypto.randomUUID()}`;
  const passwordHash = hashPassword(password);
  const avatarUrl = '/src/assets/images/studyverse_avatar_default_1795864665450.jpg';
  const cleanMajor = typeof major === 'string' ? major.trim().slice(0, 80) : 'Undergraduate Student';

  db.prepare(
    'INSERT INTO users (id, email, name, major, bio, avatar_url, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
  ).run(
    userId,
    normalizedEmail,
    name.trim(),
    cleanMajor,
    'Organizing my academic journey inside STUDYVERSE.',
    avatarUrl,
    passwordHash,
    new Date().toISOString()
  );

  const { rawToken } = createSession(userId);
  setSessionCookie(req, res, rawToken);

  res.status(201).json({
    token: rawToken,
    user: {
      id: userId,
      email: normalizedEmail,
      name: name.trim(),
      major: cleanMajor,
      bio: 'Organizing my academic journey inside STUDYVERSE.',
      avatarUrl,
    },
  });
});

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body ?? {};
  if (typeof email !== 'string' || typeof password !== 'string' || !email.trim() || !password) {
    res.status(400).json({ error: 'Email and password are required.' });
    return;
  }

  const normalizedEmail = email.trim().toLowerCase();
  const row = db
    .prepare('SELECT id, email, name, major, bio, avatar_url, password_hash FROM users WHERE email = ?')
    .get(normalizedEmail) as
    | {
        id: string;
        email: string;
        name: string;
        major: string;
        bio: string;
        avatar_url: string;
        password_hash: string;
      }
    | undefined;

  if (!row || !verifyPassword(password, row.password_hash)) {
    res.status(401).json({ error: 'Invalid email or password.' });
    return;
  }

  const { rawToken } = createSession(row.id);
  setSessionCookie(req, res, rawToken);

  res.json({
    token: rawToken,
    user: {
      id: row.id,
      email: row.email,
      name: row.name,
      major: row.major,
      bio: row.bio,
      avatarUrl: row.avatar_url,
    },
  });
});

app.post('/api/auth/demo', (req, res) => {
  const row = db
    .prepare('SELECT id, email, name, major, bio, avatar_url FROM users WHERE id = ?')
    .get('demo-student-alex') as
    | {
        id: string;
        email: string;
        name: string;
        major: string;
        bio: string;
        avatar_url: string;
      }
    | undefined;

  if (!row) {
    res.status(500).json({ error: 'Demo student profile unavailable.' });
    return;
  }

  const { rawToken } = createSession(row.id);
  setSessionCookie(req, res, rawToken);

  res.json({
    token: rawToken,
    user: {
      id: row.id,
      email: row.email,
      name: row.name,
      major: row.major,
      bio: row.bio,
      avatarUrl: row.avatar_url,
    },
  });
});

app.post('/api/auth/logout', (req: AuthedRequest, res) => {
  const authHeader = req.headers.authorization;
  if (authHeader?.startsWith('Bearer ')) {
    const hash = crypto.createHash('sha256').update(authHeader.slice(7).trim()).digest('hex');
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hash);
  }
  if (req.sessionTokenHash) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(req.sessionTokenHash);
  }
  clearSessionCookie(req, res);
  res.json({ ok: true });
});

app.get('/api/auth/me', (req: AuthedRequest, res) => {
  const resolved = resolveSessionFromRequest(req);
  if (!resolved) {
    res.json({ authenticated: false, user: null });
    return;
  }
  res.json({ authenticated: true, user: resolved.user });
});

app.patch('/api/auth/profile', requireAuth, (req: AuthedRequest, res) => {
  const { name, major, bio, avatarUrl } = req.body ?? {};
  const current = req.user!;

  const nextName =
    typeof name === 'string' && name.trim().length >= 2 && name.trim().length <= 80
      ? name.trim()
      : current.name;
  const nextMajor = typeof major === 'string' ? major.trim().slice(0, 100) : current.major;
  const nextBio = typeof bio === 'string' ? bio.trim().slice(0, 400) : current.bio;
  let nextAvatar = current.avatarUrl;
  if (typeof avatarUrl === 'string' && avatarUrl.length <= 600_000) {
    if (
      avatarUrl.startsWith('/') ||
      avatarUrl.startsWith('https://') ||
      avatarUrl.startsWith('data:image/')
    ) {
      nextAvatar = avatarUrl;
    }
  }

  db.prepare('UPDATE users SET name = ?, major = ?, bio = ?, avatar_url = ? WHERE id = ?').run(
    nextName,
    nextMajor,
    nextBio,
    nextAvatar,
    current.id
  );

  res.json({
    user: {
      ...current,
      name: nextName,
      major: nextMajor,
      bio: nextBio,
      avatarUrl: nextAvatar,
    },
  });
});

app.delete('/api/auth/account', requireAuth, (req: AuthedRequest, res) => {
  const userId = req.user!.id;
  db.prepare('DELETE FROM users WHERE id = ?').run(userId);
  clearSessionCookie(req, res);
  res.json({ ok: true });
});

// --- ISOLATED USER DATA SYNC ROUTES ---

app.get('/api/data/sync', requireAuth, (req: AuthedRequest, res) => {
  const userId = req.user!.id;
  const rows = db
    .prepare('SELECT module, data_json, updated_at FROM user_modules WHERE user_id = ?')
    .all(userId) as Array<{ module: string; data_json: string; updated_at: string }>;

  const modules: Record<string, unknown> = {};
  for (const row of rows) {
    if (ALLOWED_MODULES.has(row.module)) {
      try {
        modules[row.module] = JSON.parse(row.data_json);
      } catch {
        // skip corrupted JSON
      }
    }
  }

  res.json({ modules, syncedAt: new Date().toISOString() });
});

app.put('/api/data/:module', requireAuth, (req: AuthedRequest, res) => {
  const { module } = req.params;
  if (!ALLOWED_MODULES.has(module)) {
    res.status(400).json({ error: 'Invalid data module.' });
    return;
  }
  const payload = req.body?.data;
  if (payload === undefined) {
    res.status(400).json({ error: 'Missing data payload.' });
    return;
  }

  const serialized = JSON.stringify(payload);
  if (serialized.length > 2_500_000) {
    res.status(413).json({ error: 'Module data exceeds size limit.' });
    return;
  }

  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO user_modules (user_id, module, data_json, updated_at)
     VALUES (?, ?, ?, ?)
     ON CONFLICT(user_id, module) DO UPDATE SET data_json = excluded.data_json, updated_at = excluded.updated_at`
  ).run(req.user!.id, module, serialized, now);

  res.json({ ok: true, updatedAt: now });
});

app.get('/api/data/export', requireAuth, (req: AuthedRequest, res) => {
  const userId = req.user!.id;
  const rows = db
    .prepare('SELECT module, data_json, updated_at FROM user_modules WHERE user_id = ?')
    .all(userId) as Array<{ module: string; data_json: string; updated_at: string }>;

  const modules: Record<string, unknown> = {};
  for (const row of rows) {
    if (ALLOWED_MODULES.has(row.module)) {
      try {
        modules[row.module] = JSON.parse(row.data_json);
      } catch {
        // ignore
      }
    }
  }

  res.json({
    exportedAt: new Date().toISOString(),
    application: 'STUDYVERSE',
    profile: req.user,
    data: modules,
  });
});

// --- LIVE WEATHER PROXY (Open-Meteo) ---

app.get('/api/weather', async (req, res) => {
  try {
    const city = typeof req.query.city === 'string' ? req.query.city.trim() : '';
    const latParam = typeof req.query.lat === 'string' ? Number(req.query.lat) : NaN;
    const lonParam = typeof req.query.lon === 'string' ? Number(req.query.lon) : NaN;

    let latitude: number;
    let longitude: number;
    let locationName = 'Selected Location';
    let country = '';
    let admin1 = '';

    if (Number.isFinite(latParam) && Number.isFinite(lonParam)) {
      latitude = latParam;
      longitude = lonParam;
      locationName = typeof req.query.label === 'string' && req.query.label.trim() ? req.query.label.trim() : 'Current Location';
    } else {
      const searchCity = city || 'Seattle';
      const geoUrl = `https://geocoding-api.open-meteo.com/v1/search?name=${encodeURIComponent(searchCity)}&count=5&language=en&format=json`;
      const geoRes = await fetch(geoUrl);
      if (!geoRes.ok) {
        res.status(502).json({ error: 'Weather geocoding service unavailable.' });
        return;
      }
      const geoJson = (await geoRes.json()) as {
        results?: Array<{
          name: string;
          country?: string;
          admin1?: string;
          latitude: number;
          longitude: number;
        }>;
      };
      const match = geoJson.results?.[0];
      if (!match) {
        res.status(404).json({ error: `No location found matching "${searchCity}".` });
        return;
      }
      latitude = match.latitude;
      longitude = match.longitude;
      locationName = match.name;
      country = match.country ?? '';
      admin1 = match.admin1 ?? '';
    }

    const forecastUrl =
      `https://api.open-meteo.com/v1/forecast?latitude=${latitude}&longitude=${longitude}` +
      `&current=temperature_2m,relative_humidity_2m,apparent_temperature,is_day,weather_code,wind_speed_10m` +
      `&hourly=temperature_2m,weather_code,precipitation_probability` +
      `&daily=weather_code,temperature_2m_max,temperature_2m_min,sunrise,sunset,precipitation_probability_max` +
      `&timezone=auto&forecast_days=7`;

    const weatherRes = await fetch(forecastUrl);
    if (!weatherRes.ok) {
      res.status(502).json({ error: 'Weather forecast provider unavailable.' });
      return;
    }
    const weatherJson = await weatherRes.json();

    res.json({
      location: {
        name: locationName,
        admin1,
        country,
        latitude,
        longitude,
      },
      weather: weatherJson,
    });
  } catch (err) {
    res.status(502).json({
      error: err instanceof Error ? err.message : 'Unable to fetch live weather right now.',
    });
  }
});

// --- LIVE CURRENCY RATES PROXY (Frankfurter) ---

app.get('/api/currency', async (req, res) => {
  try {
    const base = typeof req.query.base === 'string' && /^[A-Z]{3}$/.test(req.query.base) ? req.query.base : 'USD';
    const upstream = await fetch(`https://api.frankfurter.app/latest?from=${encodeURIComponent(base)}`);
    if (!upstream.ok) {
      res.status(502).json({ error: 'Live currency exchange feed unavailable.' });
      return;
    }
    const data = await upstream.json();
    res.json(data);
  } catch {
    res.status(502).json({ error: 'Could not reach live currency exchange service.' });
  }
});

// --- MIND SPACE: GEMINI AI STUDENT COMPANION ---

const MIND_SPACE_SYSTEM_PROMPT = `You are the STUDYVERSE Mind Space Companion — a warm, calm, non-judgmental, emotionally intelligent AI companion built specifically for students.

Your role:
- Listen attentively without judgment or shame.
- Help students talk through school pressure, exam anxiety, academic stress, procrastination, friendship difficulties, family disagreements, motivation dips, overthinking, self-confidence, personal goals, and everyday feelings.
- Respond naturally, empathetically, and thoughtfully in clear, human language (not robotic bullet lists unless helpful for organizing racing thoughts).
- Help the student organize tangled thoughts into manageable next steps, suggest gentle, evidence-informed coping strategies (like grounding, breaking tasks down, self-compassion, or taking a restorative break), and encourage healthy everyday habits.
- Ask 1 gentle, caring follow-up question in your reply when natural, and provide 2–3 short optional follow-up reflection prompts in the JSON array.

Important boundaries:
- Never pretend to be a licensed therapist, psychologist, counselor, or doctor.
- Never diagnose mental health conditions or prescribe treatment.
- If a student expresses serious distress, hopelessness, self-harm, suicidal thoughts, or abuse/danger, respond with genuine warmth and clearly encourage them to reach out right away to a trusted adult, school counselor, or qualified professional (and mention free confidential support such as calling or texting 988 in the US/Canada, texting HOME to 741741, or contacting local emergency/crisis resources).`;

app.post('/api/ai/companion', async (req, res) => {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    res.status(503).json({
      error:
        'Gemini API key is not configured on the server yet. Add GEMINI_API_KEY in Settings > Secrets to chat with the Mind Space Companion.',
    });
    return;
  }

  const { messages } = req.body ?? {};
  if (!Array.isArray(messages) || messages.length === 0) {
    res.status(400).json({ error: 'Please send at least one message.' });
    return;
  }

  const cleanHistory = messages
    .filter(
      (m: unknown): m is { role: 'user' | 'assistant'; content: string } =>
        Boolean(m) &&
        typeof m === 'object' &&
        ((m as { role?: string }).role === 'user' || (m as { role?: string }).role === 'assistant') &&
        typeof (m as { content?: string }).content === 'string' &&
        (m as { content: string }).content.trim().length > 0
    )
    .slice(-20);

  if (cleanHistory.length === 0) {
    res.status(400).json({ error: 'Message content cannot be empty.' });
    return;
  }

  try {
    const ai = new GoogleGenAI({
      apiKey,
      httpOptions: {
        headers: {
          'User-Agent': 'aistudio-build',
        },
      },
    });

    const latestUserMsg = cleanHistory[cleanHistory.length - 1].content;
    const priorMessages = cleanHistory.slice(0, -1).map((m) => ({
      role: m.role === 'assistant' ? 'model' : 'user',
      parts: [{ text: m.content }],
    }));

    const chat = ai.chats.create({
      model: 'gemini-4-hydrogen',
      history: priorMessages,
      config: {
        systemInstruction: MIND_SPACE_SYSTEM_PROMPT,
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            reply: {
              type: Type.STRING,
              description: 'Empathetic, calm, helpful conversational response for the student.',
            },
            followUps: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
              description: '2 to 3 short, natural follow-up replies or reflection prompts the student can tap.',
            },
          },
          required: ['reply', 'followUps'],
        },
      },
    });

    const response = await chat.sendMessage({ message: latestUserMsg });
    const rawText = (response.text ?? '').trim();

    try {
      const parsed = JSON.parse(rawText) as { reply?: string; followUps?: string[] };
      if (parsed.reply) {
        res.json({
          reply: parsed.reply,
          followUps: Array.isArray(parsed.followUps) ? parsed.followUps.slice(0, 3) : [],
        });
        return;
      }
    } catch {
      // Fallback to raw text if model returned plain prose
    }

    res.json({
      reply: rawText || 'I am here listening. Would you like to share a bit more about what is on your mind?',
      followUps: ['Help me break this down', 'Suggest a calming reset', 'Just listen for a moment'],
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Failed to reach Gemini AI Companion.';
    const status = message.includes('403') || message.includes('PERMISSION_DENIED') ? 403 : message.includes('429') ? 429 : 502;
    res.status(status).json({ error: message });
  }
});

// --- FRONTEND STATIC / VITE MIDDLEWARE ---

async function startServer() {
  const isProd = process.env.NODE_ENV === 'production';

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build artifacts not found.');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`STUDYVERSE server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
