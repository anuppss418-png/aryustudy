// netlify/functions/verify-otp.js
// Verifies OTP token and checks username/password

exports.handler = async (event) => {
  if (event.httpMethod !== 'POST') {
    return { statusCode: 405, body: 'Method Not Allowed' };
  }

  const ADMIN_USERNAME = 'banita@123';
  const ADMIN_PASSWORD = 'banita@123';

  try {
    const { username, password, otp, token } = JSON.parse(event.body);

    // 1. Check username & password
    if (username !== ADMIN_USERNAME || password !== ADMIN_PASSWORD) {
      return {
        statusCode: 401,
        body: JSON.stringify({ error: 'Incorrect username or password.' })
      };
    }

    // 2. Decode and verify token
    const crypto = require('crypto');
    const SECRET = process.env.OTP_SECRET || 'aryu-secret-2025';

    let decoded;
    try {
      decoded = Buffer.from(token, 'base64').toString('utf8');
    } catch {
      return { statusCode: 400, body: JSON.stringify({ error: 'Invalid token.' }) };
    }

    const parts = decoded.split(':');
    if (parts.length !== 3) {
      return { statusCode: 400, body: JSON.stringify({ error: 'Malformed token.' }) };
    }

    const [storedOtp, expiresAt, storedHmac] = parts;
    const payload = `${storedOtp}:${expiresAt}`;
    const expectedHmac = crypto.createHmac('sha256', SECRET).update(payload).digest('hex');

    // 3. Verify HMAC signature
    if (storedHmac !== expectedHmac) {
      return { statusCode: 400, body: JSON.stringify({ error: 'Token tampered.' }) };
    }

    // 4. Check expiry
    if (Date.now() > parseInt(expiresAt)) {
      return { statusCode: 400, body: JSON.stringify({ error: 'OTP expired. Please request a new one.' }) };
    }

    // 5. Check OTP match
    if (otp.trim() !== storedOtp) {
      return { statusCode: 400, body: JSON.stringify({ error: 'Incorrect OTP.' }) };
    }

    // 6. Generate session token (simple JWT-like)
    const sessionPayload = `admin:${Date.now() + 8 * 60 * 60 * 1000}`; // 8 hour session
    const sessionHmac = crypto.createHmac('sha256', SECRET).update(sessionPayload).digest('hex');
    const sessionToken = Buffer.from(`${sessionPayload}:${sessionHmac}`).toString('base64');

    return {
      statusCode: 200,
      body: JSON.stringify({ success: true, sessionToken })
    };

  } catch (err) {
    console.error(err);
    return { statusCode: 500, body: JSON.stringify({ error: 'Server error.' }) };
  }
};
