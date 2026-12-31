const express = require('express');
const crypto = require('crypto');
const rateLimit = require('express-rate-limit');

const app = express();
app.set('trust proxy', 1);
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

const TOTP_SECRET = process.env.TOTP_SECRET;
const RELEASE_KEY = process.env.RELEASE_KEY;

if (!TOTP_SECRET || !RELEASE_KEY) {
  console.error('Missing TOTP_SECRET or RELEASE_KEY env vars');
  process.exit(1);
}

function base32Decode(str) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  str = str.replace(/=+$/, '').toUpperCase();
  let bits = '';
  for (const c of str) {
    const idx = alphabet.indexOf(c);
    if (idx === -1) throw new Error('Invalid base32 char: ' + c);
    bits += idx.toString(2).padStart(5, '0');
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  }
  return Buffer.from(bytes);
}

function totpCodes(secret, { step = 30, digits = 6, window = 1 } = {}) {
  const key = base32Decode(secret);
  const now = Math.floor(Date.now() / 1000 / step);
  const codes = new Set();
  for (let i = -window; i <= window; i++) {
    const counter = Buffer.alloc(8);
    const c = now + i;
    counter.writeUInt32BE(Math.floor(c / 2 ** 32), 0);
    counter.writeUInt32BE(c >>> 0, 4);
    const hmac = crypto.createHmac('sha1', key).update(counter).digest();
    const offset = hmac[hmac.length - 1] & 0x0f;
    const bin =
      ((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff);
    codes.add(String(bin % 10 ** digits).padStart(digits, '0'));
  }
  return codes;
}

const unlockLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: 'Too many attempts. Try again in a minute.'
});

app.get('/', (req, res) => res.redirect('/unlock'));

app.get('/unlock', (req, res) => {
  res.type('html').send(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Unlock</title>
<style>
  :root { color-scheme: light dark; }
  body { font-family: system-ui, sans-serif; max-width: 380px;
         margin: 80px auto; padding: 0 16px; text-align: center; }
  h1 { font-size: 1.25rem; font-weight: 600; margin-bottom: 1.5rem; }
  input {
    font-size: 2rem; letter-spacing: .4rem; width: 11rem;
    text-align: center; padding: .5rem .75rem;
    border: 1px solid #888; border-radius: 8px;
    font-variant-numeric: tabular-nums;
  }
  button {
    display: block; margin: 1rem auto 0;
    font-size: 1rem; padding: .6rem 1.6rem;
    border: 0; border-radius: 8px;
    background: #2563eb; color: white; cursor: pointer;
  }
  button:hover { background: #1d4ed8; }
  .msg { margin-top: 1rem; color: #dc2626; font-size: .9rem; }
</style>
</head>
<body>
  <h1>Enter your 6-digit code</h1>
  <form method="POST" action="/unlock" id="f">
    <input name="code" inputmode="numeric" pattern="[0-9]{6}"
           maxlength="6" autocomplete="one-time-code" required autofocus>
    <button type="submit">Unlock</button>
  </form>
  <div class="msg" id="msg"></div>
  <script>
    const f = document.getElementById('f');
    const msg = document.getElementById('msg');
    f.addEventListener('submit', async (e) => {
      e.preventDefault();
      msg.textContent = '';
      const code = f.code.value.trim();
      if (!/^\\d{6}$/.test(code)) { msg.textContent = 'Must be 6 digits.'; return; }
      const r = await fetch('/unlock', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code })
      });
      if (r.ok) {
        const data = await r.json();
        document.body.innerHTML = '<h1>Unlocked</h1><pre style="word-break:break-all;white-space:pre-wrap"></pre>';
        document.querySelector('pre').textContent = data.key;
      } else {
        const data = await r.json().catch(() => ({}));
        msg.textContent = data.error || 'Invalid or expired code.';
        f.code.value = '';
        f.code.focus();
      }
    });
  </script>
</body>
</html>`);
});

app.post('/unlock', unlockLimiter, (req, res) => {
  const code = String(req.body.code || '').trim();
  const wantsJson = req.is('application/json');

  const fail = (status, error) => {
    if (wantsJson) return res.status(status).json({ ok: false, error });
    return res.status(status).type('text').send(error);
  };

  if (!/^\d{6}$/.test(code)) return fail(400, 'Code must be 6 digits.');

  let valid;
  try {
    valid = totpCodes(TOTP_SECRET).has(code);
  } catch (e) {
    console.error('TOTP error:', e.message);
    return fail(500, 'Server misconfigured.');
  }
  if (!valid) return fail(401, 'Invalid or expired code.');

  if (wantsJson) return res.json({ ok: true, key: RELEASE_KEY });
  return res.type('text/plain').send(RELEASE_KEY);
});

const PORT = process.env.PORT || 10000;
app.listen(PORT, '0.0.0.0', () => console.log('Listening on port', PORT));