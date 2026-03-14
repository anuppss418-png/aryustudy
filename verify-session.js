// netlify/functions/verify-session.js
// Middleware helper to verify admin session token

exports.handler = async (event) => {
  if (event.httpMethod !== 'POST') {
    return { statusCode: 405, body: 'Method Not Allowed' };
  }

  try {
    const { sessionToken } = JSON.parse(event.body);
    const crypto = require('crypto');
    const SECRET = process.env.OTP_SECRET || 'aryu-secret-2025';

    const decoded = Buffer.from(sessionToken, 'base64').toString('utf8');
    const parts = decoded.split(':');
    if (parts.length !== 3) {
      return { statusCode: 401, body: JSON.stringify({ valid: false, error: 'Invalid session.' }) };
    }

    const [role, expiresAt, hmac] = parts;
    const payload = `${role}:${expiresAt}`;
    const expected = crypto.createHmac('sha256', SECRET).update(payload).digest('hex');

    if (hmac !== expected) {
      return { statusCode: 401, body: JSON.stringify({ valid: false, error: 'Session tampered.' }) };
    }

    if (Date.now() > parseInt(expiresAt)) {
      return { statusCode: 401, body: JSON.stringify({ valid: false, error: 'Session expired.' }) };
    }

    return { statusCode: 200, body: JSON.stringify({ valid: true }) };
  } catch (err) {
    return { statusCode: 500, body: JSON.stringify({ valid: false, error: 'Server error.' }) };
  }
};
