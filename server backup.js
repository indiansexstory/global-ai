require("dotenv").config();
const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { GoogleGenAI } = require("@google/genai");
const Razorpay = require("razorpay");

const razorpay = new Razorpay({
  key_id: process.env.RAZORPAY_KEY_ID,
  key_secret: process.env.RAZORPAY_KEY_SECRET
});
const ai = new GoogleGenAI({
  apiKey: process.env.GEMINI_API_KEY
});
const app = express();
const PORT = 3000;

const usersFile = path.join(__dirname, "users.json");

if (!fs.existsSync(usersFile)) {
  fs.writeFileSync(usersFile, "[]");
}

function getUsers() {
  return JSON.parse(fs.readFileSync(usersFile, "utf8"));
}

function saveUsers(users) {
  fs.writeFileSync(usersFile, JSON.stringify(users, null, 2));
}

app.use(express.json());

app.use(session({
  secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex"),
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: false,
    maxAge: 24 * 60 * 60 * 1000
  }
}));

function requireAuth(req, res, next) {
  if (!req.session.userId) {
    return res.redirect("/auth.html");
  }
  next();
}

// User Registration
app.post("/api/signup", async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (!name || !email || !password) {
      return res.status(400).json({
        error: "All fields are required."
      });
    }

    if (password.length < 8) {
      return res.status(400).json({
        error: "Password must be at least 8 characters."
      });
    }

    const users = getUsers();
    const normalizedEmail = email.trim().toLowerCase();

    if (users.some(user => user.email === normalizedEmail)) {
      return res.status(409).json({
        error: "Email already registered."
      });
    }

    const hashedPassword = await bcrypt.hash(password, 12);

    const user = {
      id: crypto.randomUUID(),
      name: name.trim(),
      email: normalizedEmail,
      password: hashedPassword
    };

    users.push(user);
    saveUsers(users);

    req.session.userId = user.id;

    res.json({
      message: "Account created successfully!"
    });

  } catch (error) {
    res.status(500).json({
      error: "Registration failed."
    });
  }
});

// User Login
app.post("/api/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({
        error: "Email and password required."
      });
    }

    const users = getUsers();

    const user = users.find(
      u => u.email === email.trim().toLowerCase()
    );

    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res.status(401).json({
        error: "Invalid email or password."
      });
    }

    req.session.regenerate(err => {
      if (err) {
        return res.status(500).json({
          error: "Login failed."
        });
      }

      req.session.userId = user.id;

      res.json({
        message: "Login successful!"
      });
    });

  } catch (error) {
    res.status(500).json({
      error: "Login failed."
    });
  }
});

// Check logged-in user
app.get("/api/me", (req, res) => {
  if (!req.session.userId) {
    return res.status(401).json({
      error: "Please login."
    });
  }

  const user = getUsers().find(
    u => u.id === req.session.userId
  );

  if (!user) {
    return res.status(401).json({
      error: "User not found."
    });
  }

  res.json({
    name: user.name,
    email: user.email
  });
});

// Logout
app.post("/api/logout", (req, res) => {
  req.session.destroy(() => {
    res.clearCookie("connect.sid");
    res.json({
      message: "Logged out successfully."
    });
  });
});

// Gemini AI Generate API
app.post("/api/generate", requireAuth, async (req, res) => {
  try {
    const { topic, language, type, details } = req.body;

    if (!topic || !topic.trim()) {
      return res.status(400).json({
        error: "Please enter a topic."
      });
    }

    if (!process.env.GEMINI_API_KEY) {
      return res.status(500).json({
        error: "Gemini API key is missing."
      });
    }

    const prompt = `
You are an expert AI content writer.

Create content for: ${type || "General Content"}
Topic: ${topic}
Language: ${language || "English"}
Additional details: ${details || "None"}

Write useful, clear and original content.
`;

    const response = await ai.models.generateContent({
      model: "gemini-3.5-flash-lite",
      contents: prompt
    });

    res.json({
      content: response.text
    });

  } catch (error) {
    console.error("Gemini API Error:", error);

    res.status(500).json({
      error: "AI generation failed. Please try again."
    });
  }
});

// Razorpay Test Order API
app.post("/api/create-order", requireAuth, async (req, res) => {
  try {
    const { plan } = req.body;

    // Fixed prices in paise (not taken from browser)
    const plans = {
      starter: {
        amount: 499 * 100,
        name: "Starter Plan"
      },
      pro: {
        amount: 999 * 100,
        name: "Pro Plan"
      }
    };

    if (!plans[plan]) {
      return res.status(400).json({
        error: "Invalid plan selected."
      });
    }

    const order = await razorpay.orders.create({
      amount: plans[plan].amount,
      currency: "INR",
      receipt: "order_" + Date.now(),
      notes: {
        plan: plan
      }
    });

    res.json({
      id: order.id,
      amount: order.amount,
      currency: order.currency,
      plan: plans[plan].name
    });

  } catch (error) {
    console.error("Razorpay Order Error:", error);

    res.status(500).json({
      error: "Unable to create payment order."
    });
  }
});


app.post("/api/verify-payment", requireAuth, async (req, res) => {
  try {
    const {
      razorpay_order_id,
      razorpay_payment_id,
      razorpay_signature
    } = req.body;

    if (
      !razorpay_order_id ||
      !razorpay_payment_id ||
      !razorpay_signature
    ) {
      return res.status(400).json({
        success: false,
        error: "Payment details are incomplete."
      });
    }

    // Verify payment signature
    const expectedSignature = crypto
      .createHmac("sha256", process.env.RAZORPAY_KEY_SECRET)
      .update(razorpay_order_id + "|" + razorpay_payment_id)
      .digest("hex");

    const signaturesMatch =
      expectedSignature.length === razorpay_signature.length &&
      crypto.timingSafeEqual(
        Buffer.from(expectedSignature),
        Buffer.from(razorpay_signature)
      );

    if (!signaturesMatch) {
      return res.status(400).json({
        success: false,
        error: "Payment signature verification failed."
      });
    }

    // Fetch actual order and payment from Razorpay
    const order = await razorpay.orders.fetch(razorpay_order_id);
    const payment = await razorpay.payments.fetch(razorpay_payment_id);

    if (
      payment.order_id !== order.id ||
      payment.status !== "captured" ||
      payment.amount !== order.amount ||
      payment.currency !== order.currency ||
      order.status !== "paid"
    ) {
      return res.status(400).json({
        success: false,
        error: "Payment is not captured successfully."
      });
    }

    res.json({
      success: true,
      message: "Payment verified successfully."
    });

  } catch (error) {
    console.error("Payment Verification Error:", error);

    res.status(500).json({
      success: false,
      error: "Payment verification failed."
    });
  }
});


// Protect Dashboard
app.get("/dashboard.html", requireAuth, (req, res) => {
  res.sendFile(path.join(__dirname, "dashboard.html"));
});

// Serve website files
app.use(express.static(__dirname));

app.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
});
