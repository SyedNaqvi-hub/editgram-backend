// =============================================
// EditGram - Backend Server (server.js)
// Deploy this FREE on Render.com
// =============================================
// 
// STEP 1: Install dependencies
//   npm install express @supabase/supabase-js bcryptjs jsonwebtoken cors dotenv
//
// STEP 2: Create a .env file with:
//   SUPABASE_URL=https://yourproject.supabase.co
//   SUPABASE_SERVICE_KEY=your_service_role_key
//   JWT_SECRET=any_random_long_string_here
//   INSTAGRAM_APP_ID=your_meta_app_id
//   INSTAGRAM_APP_SECRET=your_meta_app_secret
//   FRONTEND_URL=https://your-netlify-site.netlify.app
//   PORT=3000
//
// STEP 3: Run with: node server.js
// =============================================

require('dotenv').config();
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const { createClient } = require('@supabase/supabase-js');

const app = express();
const PORT = process.env.PORT || 3000;

// ── Supabase connection ──────────────────────
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_KEY  // Service key = full access (backend only!)
);

// ── Middleware ───────────────────────────────
app.use(cors({ origin: process.env.FRONTEND_URL }));
app.use(express.json());

// ── Helper: Create JWT token ─────────────────
function createToken(userId) {
  return jwt.sign(
    { userId },
    process.env.JWT_SECRET,
    { expiresIn: '7d' } // Token lasts 7 days (stay logged in)
  );
}

// ── Helper: Verify JWT token ─────────────────
function verifyToken(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token provided' });
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired token' });
  }
}

// ═══════════════════════════════════════════
// ROUTE 1: REGISTER (Email + Password)
// POST /auth/register
// Body: { name, email, password }
// ═══════════════════════════════════════════
app.post('/auth/register', async (req, res) => {
  try {
    const { name, email, password } = req.body;

    // Basic validation
    if (!name || !email || !password)
      return res.status(400).json({ error: 'All fields are required' });
    if (password.length < 8)
      return res.status(400).json({ error: 'Password must be at least 8 characters' });

    // Check if email already exists in Supabase
    const { data: existing } = await supabase
      .from('users')
      .select('id')
      .eq('email', email)
      .single();

    if (existing)
      return res.status(400).json({ error: 'Email already registered' });

    // Hash the password (10 salt rounds)
    const password_hash = await bcrypt.hash(password, 10);

    // Save user to Supabase
    const { data: user, error } = await supabase
      .from('users')
      .insert({ name, email, password_hash })
      .select('id, name, email, created_at')
      .single();

    if (error) throw error;

    // Create JWT token
    const token = createToken(user.id);

    // Save session to Supabase
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000); // 7 days
    await supabase.from('sessions').insert({
      user_id: user.id,
      token,
      expires_at: expiresAt.toISOString()
    });

    res.status(201).json({
      message: 'Account created!',
      token,
      user: { id: user.id, name: user.name, email: user.email }
    });

  } catch (err) {
    console.error('Register error:', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// ═══════════════════════════════════════════
// ROUTE 2: LOGIN (Email + Password)
// POST /auth/login
// Body: { email, password }
// ═══════════════════════════════════════════
app.post('/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password)
      return res.status(400).json({ error: 'Email and password required' });

    // Find user in Supabase by email
    const { data: user, error } = await supabase
      .from('users')
      .select('id, name, email, password_hash, profile_picture')
      .eq('email', email)
      .single();

    if (error || !user)
      return res.status(400).json({ error: 'No account found with this email' });

    // Compare password with stored hash using bcrypt
    const passwordMatch = await bcrypt.compare(password, user.password_hash);
    if (!passwordMatch)
      return res.status(400).json({ error: 'Wrong password' });

    // Update last_login time
    await supabase
      .from('users')
      .update({ last_login: new Date().toISOString() })
      .eq('id', user.id);

    // Create new JWT token
    const token = createToken(user.id);

    // Save session
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);
    await supabase.from('sessions').insert({
      user_id: user.id,
      token,
      expires_at: expiresAt.toISOString()
    });

    res.json({
      message: 'Logged in!',
      token,
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        profile_picture: user.profile_picture
      }
    });

  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// ═══════════════════════════════════════════
// ROUTE 3: GET CURRENT USER (Check if logged in)
// GET /auth/me
// Header: Authorization: Bearer <token>
// ═══════════════════════════════════════════
app.get('/auth/me', verifyToken, async (req, res) => {
  try {
    const { data: user, error } = await supabase
      .from('users')
      .select('id, name, email, instagram_username, profile_picture, created_at')
      .eq('id', req.user.userId)
      .single();

    if (error || !user)
      return res.status(404).json({ error: 'User not found' });

    res.json({ user });
  } catch (err) {
    res.status(500).json({ error: 'Something went wrong' });
  }
});

// ═══════════════════════════════════════════
// ROUTE 4: LOGOUT
// POST /auth/logout
// Header: Authorization: Bearer <token>
// ═══════════════════════════════════════════
app.post('/auth/logout', verifyToken, async (req, res) => {
  const token = req.headers.authorization?.split(' ')[1];
  await supabase.from('sessions').delete().eq('token', token);
  res.json({ message: 'Logged out successfully' });
});

// ═══════════════════════════════════════════
// ROUTE 5: INSTAGRAM OAUTH - Step 1
// GET /auth/instagram
// Redirects user to Instagram login page
// ═══════════════════════════════════════════
app.get('/auth/instagram', (req, res) => {
  const params = new URLSearchParams({
    client_id: process.env.INSTAGRAM_APP_ID,
    redirect_uri: `${req.protocol}://${req.get('host')}/auth/instagram/callback`,
    scope: 'user_profile,user_media',
    response_type: 'code'
  });
  res.redirect(`https://api.instagram.com/oauth/authorize?${params}`);
});

// ═══════════════════════════════════════════
// ROUTE 6: INSTAGRAM OAUTH - Step 2 (Callback)
// GET /auth/instagram/callback
// Instagram redirects here after user logs in
// ═══════════════════════════════════════════
app.get('/auth/instagram/callback', async (req, res) => {
  try {
    const { code } = req.query;
    if (!code) return res.redirect(`${process.env.FRONTEND_URL}?error=instagram_cancelled`);

    // Exchange code for access token
    const tokenRes = await fetch('https://api.instagram.com/oauth/access_token', {
      method: 'POST',
      body: new URLSearchParams({
        client_id: process.env.INSTAGRAM_APP_ID,
        client_secret: process.env.INSTAGRAM_APP_SECRET,
        grant_type: 'authorization_code',
        redirect_uri: `${req.protocol}://${req.get('host')}/auth/instagram/callback`,
        code
      })
    });

    const tokenData = await tokenRes.json();
    if (tokenData.error_type) throw new Error(tokenData.error_message);

    const { access_token, user_id } = tokenData;

    // Get Instagram profile info
    const profileRes = await fetch(
      `https://graph.instagram.com/${user_id}?fields=id,username,profile_picture_url&access_token=${access_token}`
    );
    const profile = await profileRes.json();

    // Check if user already exists in our database
    const { data: existingUser } = await supabase
      .from('users')
      .select('id, name, instagram_username')
      .eq('instagram_id', profile.id)
      .single();

    let userId;

    if (existingUser) {
      // User exists — update their token
      await supabase
        .from('users')
        .update({
          instagram_access_token: access_token,
          last_login: new Date().toISOString()
        })
        .eq('id', existingUser.id);
      userId = existingUser.id;
    } else {
      // New user — create their account
      const { data: newUser, error } = await supabase
        .from('users')
        .insert({
          instagram_id: profile.id,
          instagram_username: profile.username,
          instagram_access_token: access_token,
          name: profile.username,
          profile_picture: profile.profile_picture_url
        })
        .select('id')
        .single();

      if (error) throw error;
      userId = newUser.id;
    }

    // Create JWT and redirect to frontend
    const token = createToken(userId);
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);
    await supabase.from('sessions').insert({
      user_id: userId,
      token,
      expires_at: expiresAt.toISOString()
    });

    // Send token to frontend via URL
    res.redirect(`${process.env.FRONTEND_URL}?token=${token}`);

  } catch (err) {
    console.error('Instagram OAuth error:', err);
    res.redirect(`${process.env.FRONTEND_URL}?error=instagram_failed`);
  }
});

// ═══════════════════════════════════════════
// ROUTE 7: SAVE EDITED IMAGE
// POST /images/save
// Header: Authorization: Bearer <token>
// ═══════════════════════════════════════════
app.post('/images/save', verifyToken, async (req, res) => {
  try {
    const { original_url, edited_url, filter_used, adjustments, title } = req.body;

    const { data, error } = await supabase
      .from('edited_images')
      .insert({
        user_id: req.user.userId,
        original_url,
        edited_url,
        filter_used,
        adjustments,
        title
      })
      .select()
      .single();

    if (error) throw error;
    res.status(201).json({ message: 'Image saved!', image: data });
  } catch (err) {
    res.status(500).json({ error: 'Could not save image' });
  }
});

// ═══════════════════════════════════════════
// ROUTE 8: GET USER'S SAVED IMAGES
// GET /images
// Header: Authorization: Bearer <token>
// ═══════════════════════════════════════════
app.get('/images', verifyToken, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('edited_images')
      .select('*')
      .eq('user_id', req.user.userId)
      .order('created_at', { ascending: false });

    if (error) throw error;
    res.json({ images: data });
  } catch (err) {
    res.status(500).json({ error: 'Could not fetch images' });
  }
});

// ── Health check ─────────────────────────────
app.get('/', (req, res) => {
  res.json({ status: 'EditGram backend running!', version: '1.0.0' });
});

// ── Start server ─────────────────────────────
app.listen(PORT, () => {
  console.log(`EditGram backend running on port ${PORT}`);
});
