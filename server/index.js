require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const redis = require('redis');
const speakeasy = require('speakeasy');
const QRCode = require('qrcode');
const crypto = require('crypto');

const app = express();

app.use(cors());
app.use(express.json());

// MongoDB Connection
mongoose.connect(process.env.MONGO_URI)
  .then(() => console.log('MongoDB Connected'))
  .catch(err => console.log(err));

// Redis Connection
const rclient = redis.createClient({
  url: process.env.REDIS_URL
});

rclient.connect()
  .then(() => console.log('Redis Connected'))
  .catch(err => console.log(err));

// Models
const User = mongoose.model('User', {
  email: String,
  password: String,
  mfaSecret: String
});

const Todo = mongoose.model('Todo', {
  userId: String,
  task: String
});

// JWT Middleware
function auth(req, res, next) {
  const token = req.headers.authorization;

  if (!token) {
    return res.status(401).send('Unauthorized');
  }

  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    res.status(401).send('Invalid Token');
  }
}

// AES Encryption
function encrypt(text) {
  const cipher = crypto.createCipheriv(
    'aes-256-cbc',
    Buffer.from(process.env.AES_KEY),
    Buffer.alloc(16, 0)
  );

  return cipher.update(text, 'utf8', 'hex') + cipher.final('hex');
}

function decrypt(text) {
  const decipher = crypto.createDecipheriv(
    'aes-256-cbc',
    Buffer.from(process.env.AES_KEY),
    Buffer.alloc(16, 0)
  );

  return decipher.update(text, 'hex', 'utf8') + decipher.final('utf8');
}

// ================= REGISTER WITH MFA QR =================
app.post('/register', async (req, res) => {
  try {
    const hashedPassword = await bcrypt.hash(req.body.password, 10);

    const secret = speakeasy.generateSecret({
      name: `TodoApp (${req.body.email})`
    });

    const user = await User.create({
      email: req.body.email,
      password: hashedPassword,
      mfaSecret: secret.base32
    });

    QRCode.toDataURL(secret.otpauth_url, (err, qr) => {
      if (err) {
        return res.status(500).send('QR Failed');
      }

      res.json({
        message: 'Registered Successfully',
        qr,
        userId: user._id
      });
    });
  } catch (err) {
    console.log(err);
    res.status(500).send('Registration Failed');
  }
});

// ================= LOGIN PASSWORD STEP =================
app.post('/login', async (req, res) => {
  try {
    const user = await User.findOne({
      email: req.body.email
    });

    if (!user) {
      return res.status(400).send('User Not Found');
    }

    const valid = await bcrypt.compare(
      req.body.password,
      user.password
    );

    if (!valid) {
      return res.status(400).send('Invalid Password');
    }

    res.json({
      mfaRequired: true,
      userId: user._id
    });
  } catch (err) {
    console.log(err);
    res.status(500).send('Login Failed');
  }
});

// ================= OTP VERIFY =================
app.post('/mfa/verify', async (req, res) => {
  try {
    const user = await User.findById(req.body.userId);

    if (!user) {
      return res.status(404).send('User Not Found');
    }

    const verified = speakeasy.totp.verify({
      secret: user.mfaSecret,
      encoding: 'base32',
      token: req.body.token,
      window: 1
    });

    if (!verified) {
      return res.status(400).send('Invalid OTP');
    }

    const token = jwt.sign(
      { id: user._id },
      process.env.JWT_SECRET,
      { expiresIn: '1d' }
    );

    res.json({ token });
  } catch (err) {
    console.log(err);
    res.status(500).send('OTP Verification Failed');
  }
});

// ================= CREATE TODO =================
app.post('/todo', auth, async (req, res) => {
  try {
    await Todo.create({
      userId: req.user.id,
      task: encrypt(req.body.task)
    });

    await rclient.del(req.user.id);

    res.send('Todo Added');
  } catch (err) {
    console.log(err);
    res.status(500).send('Add Todo Failed');
  }
});

// ================= GET TODOS =================
app.get('/todo', auth, async (req, res) => {
  try {
    const cache = await rclient.get(req.user.id);

    if (cache) {
      return res.json(JSON.parse(cache));
    }

    const todos = await Todo.find({
      userId: req.user.id
    });

    const data = todos.map(todo => ({
      _id: todo._id,
      task: decrypt(todo.task)
    }));

    await rclient.set(req.user.id, JSON.stringify(data));

    res.json(data);
  } catch (err) {
    console.log(err);
    res.status(500).send('Get Todo Failed');
  }
});

// ================= UPDATE TODO =================
app.put('/todo/:id', auth, async (req, res) => {
  try {
    await Todo.findByIdAndUpdate(req.params.id, {
      task: encrypt(req.body.task)
    });

    await rclient.del(req.user.id);

    res.send('Todo Updated');
  } catch (err) {
    console.log(err);
    res.status(500).send('Update Failed');
  }
});

// ================= DELETE TODO =================
app.delete('/todo/:id', auth, async (req, res) => {
  try {
    await Todo.findByIdAndDelete(req.params.id);

    await rclient.del(req.user.id);

    res.send('Todo Deleted');
  } catch (err) {
    console.log(err);
    res.status(500).send('Delete Failed');
  }
});

app.listen(5000, () => {
  console.log('Server running on port 5000');
});