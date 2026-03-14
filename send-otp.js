// netlify/functions/send-otp.js
// Uses Resend (free email API) to send OTP to admin email

exports.handler = async (event) => {
  if (event.httpMethod !== 'POST') {
    return { statusCode: 405, body: 'Method Not Allowed' };
  }

  const ADMIN_EMAIL = 'aryansidar.ss805@gmail.com';
  const RESEND_API_KEY = process.env.RESEND_API_KEY; // Set in Netlify dashboard

  try {
    const { email } = JSON.parse(event.body);

    // Only allow the registered admin email
    if (email !== ADMIN_EMAIL) {
      return {
        statusCode: 403,
        body: JSON.stringify({ error: 'Unauthorized email address.' })
      };
    }

    // Generate 6-digit OTP
    const otp = Math.floor(100000 + Math.random() * 900000).toString();
    const expiresAt = Date.now() + 5 * 60 * 1000; // 5 minutes

    // Store OTP temporarily using Netlify Blobs or env (we'll use a signed token approach)
    // We encode otp+expiry in a signed string sent back to client, verified on confirm
    const crypto = require('crypto');
    const SECRET = process.env.OTP_SECRET || 'aryu-secret-2025';
    const payload = `${otp}:${expiresAt}`;
    const hmac = crypto.createHmac('sha256', SECRET).update(payload).digest('hex');
    const token = Buffer.from(`${payload}:${hmac}`).toString('base64');

    // Send email via Resend
    const emailRes = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${RESEND_API_KEY}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        from: 'ARYU Study Tool <onboarding@resend.dev>',
        to: [ADMIN_EMAIL],
        subject: '🔐 Your Admin OTP - ARYU Study Tool',
        html: `
          <div style="font-family:'Segoe UI',sans-serif;max-width:480px;margin:0 auto;background:#0a0c10;color:#e2e8f0;border-radius:16px;overflow:hidden;border:1px solid #ffffff15">
            <div style="background:linear-gradient(135deg,#7c3aed,#4f8ef7);padding:2rem;text-align:center">
              <h1 style="margin:0;font-size:1.8rem;letter-spacing:-1px">ARYU Study Tool</h1>
              <p style="margin:.3rem 0 0;opacity:.8;font-size:.9rem">Admin Panel Login OTP</p>
            </div>
            <div style="padding:2rem;text-align:center">
              <p style="color:#94a3b8;margin-bottom:1rem">Your one-time password is:</p>
              <div style="background:#1a2030;border:2px dashed #4f8ef740;border-radius:12px;padding:1.5rem;margin:1rem 0">
                <span style="font-size:2.5rem;font-weight:800;letter-spacing:8px;color:#4f8ef7">${otp}</span>
              </div>
              <p style="color:#64748b;font-size:.82rem;margin-top:1rem">⏱ Valid for <strong style="color:#f59e0b">5 minutes</strong> only</p>
              <p style="color:#64748b;font-size:.78rem;margin-top:.5rem">If you didn't request this, please ignore this email.</p>
            </div>
            <div style="padding:1rem 2rem;border-top:1px solid #ffffff10;text-align:center">
              <p style="color:#334155;font-size:.75rem;margin:0">© 2025 ARYU Study Tool • Admin Security System</p>
            </div>
          </div>
        `
      })
    });

    if (!emailRes.ok) {
      const err = await emailRes.text();
      console.error('Resend error:', err);
      return { statusCode: 500, body: JSON.stringify({ error: 'Failed to send email.' }) };
    }

    return {
      statusCode: 200,
      body: JSON.stringify({ success: true, token })
    };

  } catch (err) {
    console.error(err);
    return { statusCode: 500, body: JSON.stringify({ error: 'Server error.' }) };
  }
};
