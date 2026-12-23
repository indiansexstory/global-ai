
require("dotenv").config();

const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { GoogleGenAI } = require("@google/genai");
const Razorpay = require("razorpay");

const app = express();
const PORT = 3000;

const usersFile = path.join(__dirname, "users.json");
const activityFile = path.join(__dirname, "activity.json");

for (const file of [usersFile, activityFile]) {
  if (!fs.existsSync(file)) fs.writeFileSync(file, "[]");
}

// --------------------------------------------------
// FILE FUNCTIONS
// --------------------------------------------------

function getUsers() {
  return JSON.parse(fs.readFileSync(usersFile, "utf8"));
}

function saveUsers(users) {
  fs.writeFileSync(usersFile, JSON.stringify(users, null, 2));
}

function getActivities() {
  try {
    const data = JSON.parse(fs.readFileSync(activityFile, "utf8"));
    return Array.isArray(data) ? data : [];
  } catch {
    return [];
  }
}

function recordActivity(userId, event, details = {}) {
  try {
    const safeDetails = {};

    for (const key of [
      "tool",
      "plan",
      "oldPlan",
      "newPlan",
      "reason",
      "accountStatus"
    ]) {
      if (typeof details[key] === "string") {
        safeDetails[key] = details[key].slice(0, 300);
      }
    }

    if (Number.isFinite(details.amount)) {
      safeDetails.amount = details.amount;
    }

    const activities = getActivities();

    activities.unshift({
      id: crypto.randomUUID(),
      userId: String(userId),
      event,
      details: safeDetails,
      createdAt: new Date().toISOString()
    });

    if (activities.length > 5000) {
      activities.length = 5000;
    }

    fs.writeFileSync(
      activityFile,
      JSON.stringify(activities, null, 2)
    );
  } catch (error) {
    console.error("Activity Error:", error);
  }
}

// --------------------------------------------------
// AI AND RAZORPAY
// --------------------------------------------------

const ai = new GoogleGenAI({
  apiKey: process.env.GEMINI_API_KEY
});

const razorpay = new Razorpay({
  key_id: process.env.RAZORPAY_KEY_ID,
  key_secret: process.env.RAZORPAY_KEY_SECRET
});

app.use(express.json({ limit: "1mb" }));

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

// --------------------------------------------------
// LOGIN ATTEMPTS PROTECTION
// --------------------------------------------------

const loginAttempts = new Map();

const LOGIN_MAX_ATTEMPTS = 5;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;

function getLoginKey(req, email) {
  return `${req.ip}|${email.trim().toLowerCase()}`;
}

function checkLoginAttempts(req, res, next) {
  const email = typeof req.body.email === "string"
    ? req.body.email
    : "";

  const key = getLoginKey(req, email);
  const now = Date.now();
  const record = loginAttempts.get(key);

  if (!record || now - record.firstAttempt >= LOGIN_WINDOW_MS) {
    loginAttempts.delete(key);
    return next();
  }

  if (record.count >= LOGIN_MAX_ATTEMPTS) {
    const waitSeconds = Math.ceil(
      (LOGIN_WINDOW_MS - (now - record.firstAttempt)) / 1000
    );

    return res.status(429).json({
      error: `Too many login attempts. Please try again after ${waitSeconds} seconds.`
    });
  }

  next();
}

function recordFailedLogin(req) {
  const email = typeof req.body.email === "string"
    ? req.body.email
    : "";

  const key = getLoginKey(req, email);
  const now = Date.now();
  let record = loginAttempts.get(key);

  if (!record || now - record.firstAttempt >= LOGIN_WINDOW_MS) {
    record = {
      count: 0,
      firstAttempt: now
    };
  }

  record.count++;
  loginAttempts.set(key, record);
}

function clearLoginAttempts(req) {
  const email = typeof req.body.email === "string"
    ? req.body.email
    : "";

  loginAttempts.delete(getLoginKey(req, email));
}

// --------------------------------------------------
// AUTH CHECK
// --------------------------------------------------

function requireAuth(req, res, next) {
  if (!req.session.userId) {
    return res.status(401).json({
      error: "Please login."
    });
  }

  try {
    const user = getUsers().find(
      u => u.id === req.session.userId
    );

    if (!user) {
      return req.session.destroy(() => {
        res.clearCookie("connect.sid");
        res.status(401).json({
          error: "User not found. Please login again."
        });
      });
    }

    if (user.accountStatus === "suspended") {
      return req.session.destroy(() => {
        res.clearCookie("connect.sid");
        res.status(403).json({
          error: "Your account has been suspended. Please contact the administrator."
        });
      });
    }

    next();

  } catch (error) {
    console.error("Authentication Error:", error);
    res.status(500).json({
      error: "Unable to verify account."
    });
  }
}

// --------------------------------------------------
// ADMIN SECURITY WITH 30-MINUTE TIMEOUT
// --------------------------------------------------

const ADMIN_IDLE_TIMEOUT_MS = 30 * 60 * 1000;

function requireAdmin(req, res, next) {
  try {
    const adminEmail = (process.env.ADMIN_EMAIL || "")
      .trim()
      .toLowerCase();

    if (!adminEmail) {
      return res.status(503).json({
        error: "Admin email is not configured."
      });
    }

    if (!req.session.userId) {
      return res.status(401).json({
        error: "Please login."
      });
    }

    const user = getUsers().find(
      u => u.id === req.session.userId
    );

    if (
      !user ||
      (user.email || "").trim().toLowerCase() !== adminEmail
    ) {
      return res.status(403).json({
        error: "Admin access denied."
      });
    }

    const now = Date.now();
    const lastActivity = Number(req.session.lastAdminActivity);

    if (
      Number.isFinite(lastActivity) &&
      lastActivity > 0 &&
      now - lastActivity > ADMIN_IDLE_TIMEOUT_MS
    ) {
      return req.session.destroy(() => {
        res.clearCookie("connect.sid");
        res.status(401).json({
          error: "Admin session expired. Please login again."
        });
      });
    }

    req.session.lastAdminActivity = now;
    next();

  } catch (error) {
    console.error("Admin Check Error:", error);
    res.status(500).json({
      error: "Unable to verify admin access."
    });
  }
}

// --------------------------------------------------
// PLANS
// --------------------------------------------------

const PLAN_DURATION_DAYS = 30;
const PLAN_DURATION_MS = PLAN_DURATION_DAYS * 24 * 60 * 60 * 1000;

const plans = {
  starter: {
    amount: 49900,
    name: "Starter Plan"
  },
  pro: {
    amount: 99900,
    name: "Pro Plan"
  }
};

function getDailyLimit(plan) {
  return {
    free: 5,
    starter: 50,
    pro: 200
  }[plan] || 5;
}

// --------------------------------------------------
// SUBSCRIPTION FUNCTIONS
// --------------------------------------------------

function updateUserSubscription(user) {
  let changed = false;

  if (!user.accountStatus) {
    user.accountStatus = "active";
    changed = true;
  }

  if (user.subscriptionStatus === "active") {
    let expiry = user.subscriptionExpiresAt
      ? new Date(user.subscriptionExpiresAt).getTime()
      : NaN;

    if (!Number.isFinite(expiry)) {
      const start = new Date(user.subscriptionStartedAt).getTime();

      if (Number.isFinite(start)) {
        expiry = start + PLAN_DURATION_MS;
        user.subscriptionExpiresAt = new Date(expiry).toISOString();
        changed = true;
      }
    }

    if (!Number.isFinite(expiry) || Date.now() >= expiry) {
      user.plan = "free";
      user.subscriptionStatus = "expired";
      changed = true;
    }
  }

  const today = new Date().toISOString().slice(0, 10);

  if (user.dailyUsageDate !== today) {
    user.dailyUsageDate = today;
    user.dailyGenerations = 0;
    changed = true;
  }

  if (
    !Number.isInteger(user.dailyGenerations) ||
    user.dailyGenerations < 0
  ) {
    user.dailyGenerations = 0;
    changed = true;
  }

  return changed;
}

function getCurrentPlan(user) {
  const plan = (user.plan || "free").toLowerCase();

  if (
    user.subscriptionStatus === "active" &&
    ["starter", "pro"].includes(plan)
  ) {
    const expiry = new Date(user.subscriptionExpiresAt).getTime();

    if (Number.isFinite(expiry) && Date.now() < expiry) {
      return plan;
    }
  }

  return "free";
}

// --------------------------------------------------
// GENERATION LIMIT
// --------------------------------------------------

function requireGenerationLimit(req, res, next) {
  try {
    const users = getUsers();
    const user = users.find(
      u => u.id === req.session.userId
    );

    if (!user) {
      return res.status(401).json({
        error: "User not found. Please login again."
      });
    }

    if (updateUserSubscription(user)) {
      saveUsers(users);
    }

    const plan = getCurrentPlan(user);
    const limit = getDailyLimit(plan);
    const used = user.dailyGenerations;

    if (used >= limit) {
      return res.status(429).json({
        error: "Daily AI generation limit reached. Please try again tomorrow.",
        dailyLimit: limit,
        usedToday: used,
        remainingToday: 0
      });
    }

    req.generationUserId = user.id;
    next();

  } catch (error) {
    console.error("Generation Limit Error:", error);
    res.status(500).json({
      error: "Unable to check daily usage."
    });
  }
}

function recordGeneration(userId) {
  const users = getUsers();
  const user = users.find(u => u.id === userId);

  if (!user) {
    throw new Error("User not found.");
  }

  updateUserSubscription(user);
  user.dailyGenerations = (user.dailyGenerations || 0) + 1;

  saveUsers(users);

  const limit = getDailyLimit(getCurrentPlan(user));

  return {
    usedToday: user.dailyGenerations,
    dailyLimit: limit,
    remainingToday: Math.max(0, limit - user.dailyGenerations)
  };
}

// --------------------------------------------------
// SIGNUP
// --------------------------------------------------

app.post("/api/signup", async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (
      typeof name !== "string" ||
      typeof email !== "string" ||
      typeof password !== "string" ||
      !name.trim() ||
      !email.trim() ||
      !password
    ) {
      return res.status(400).json({
        error: "All fields are required."
      });
    }

    if (name.trim().length < 2 || name.trim().length > 60) {
      return res.status(400).json({
        error: "Name must be 2 to 60 characters."
      });
    }

    if (password.length < 8 || password.length > 128) {
      return res.status(400).json({
        error: "Password must be 8 to 128 characters."
      });
    }

    const users = getUsers();
    const normalizedEmail = email.trim().toLowerCase();

    if (users.some(u => u.email === normalizedEmail)) {
      return res.status(409).json({
        error: "Email already registered."
      });
    }

    const hashedPassword = await bcrypt.hash(password, 12);

    const user = {
      id: crypto.randomUUID(),
      name: name.trim(),
      email: normalizedEmail,
      password: hashedPassword,
      createdAt: new Date().toISOString(),
      accountStatus: "active",
      accountStatusLog: [],
      plan: "free",
      subscriptionStatus: "inactive",
      subscriptionStartedAt: null,
      subscriptionExpiresAt: null,
      razorpayPaymentId: null,
      paymentHistory: [],
      dailyUsageDate: new Date().toISOString().slice(0, 10),
      dailyGenerations: 0,
      planChangeLog: []
    };

    users.push(user);
    saveUsers(users);

    req.session.regenerate(err => {
      if (err) {
        return res.status(500).json({
          error: "Session could not be created."
        });
      }

      req.session.userId = user.id;
      recordActivity(user.id, "signup");

      req.session.save(saveError => {
        if (saveError) {
          return res.status(500).json({
            error: "Session could not be saved."
          });
        }

        res.json({
          message: "Account created successfully!"
        });
      });
    });

  } catch (error) {
    console.error("Signup Error:", error);
    res.status(500).json({
      error: "Registration failed."
    });
  }
});

// --------------------------------------------------
// LOGIN WITH ATTEMPT PROTECTION
// --------------------------------------------------

app.post("/api/login", checkLoginAttempts, async (req, res) => {
  try {
    const { email, password } = req.body;

    if (
      typeof email !== "string" ||
      typeof password !== "string"
    ) {
      return res.status(400).json({
        error: "Email and password required."
      });
    }

    const user = getUsers().find(
      u => u.email === email.trim().toLowerCase()
    );

    if (
      !user ||
      !(await bcrypt.compare(password, user.password))
    ) {
      recordFailedLogin(req);

      return res.status(401).json({
        error: "Invalid email or password."
      });
    }

    if (user.accountStatus === "suspended") {
      return res.status(403).json({
        error: "Your account has been suspended. Please contact the administrator."
      });
    }

    clearLoginAttempts(req);

    req.session.regenerate(err => {
      if (err) {
        return res.status(500).json({
          error: "Login failed."
        });
      }

      req.session.userId = user.id;

      recordActivity(user.id, "login");

      req.session.save(saveError => {
        if (saveError) {
          return res.status(500).json({
            error: "Login session failed."
          });
        }

        res.json({
          message: "Login successful!"
        });
      });
    });

  } catch (error) {
    console.error("Login Error:", error);
    res.status(500).json({
      error: "Login failed."
    });
  }
});

// --------------------------------------------------
// CURRENT USER
// --------------------------------------------------

app.get("/api/me", requireAuth, (req, res) => {
  try {
    const users = getUsers();
    const user = users.find(
      u => u.id === req.session.userId
    );

    if (!user) {
      return res.status(401).json({
        error: "User not found."
      });
    }

    if (updateUserSubscription(user)) {
      saveUsers(users);
    }

    const plan = getCurrentPlan(user);
    const dailyLimit = getDailyLimit(plan);

    const adminEmail = (process.env.ADMIN_EMAIL || "")
      .trim()
      .toLowerCase();

    res.json({
      name: user.name,
      email: user.email,
      plan,
      accountStatus: user.accountStatus || "active",
      subscriptionStatus: user.subscriptionStatus || "inactive",
      subscriptionStartedAt: user.subscriptionStartedAt || null,
      subscriptionExpiresAt: user.subscriptionExpiresAt || null,
      dailyLimit,
      usedToday: user.dailyGenerations,
      remainingToday: Math.max(0, dailyLimit - user.dailyGenerations),
      isAdmin: Boolean(
        adminEmail &&
        user.email.toLowerCase() === adminEmail
      )
    });

  } catch (error) {
    console.error("Me API Error:", error);
    res.status(500).json({
      error: "Unable to load user."
    });
  }
});

// --------------------------------------------------
// PROFILE UPDATE NAME
// --------------------------------------------------

app.post("/api/profile/update-name", requireAuth, (req, res) => {
  try {
    const name = typeof req.body.name === "string"
      ? req.body.name.trim()
      : "";

    if (name.length < 2 || name.length > 60) {
      return res.status(400).json({
        success: false,
        error: "Name must be between 2 and 60 characters."
      });
    }

    const users = getUsers();
    const user = users.find(
      u => u.id === req.session.userId
    );

    if (!user) {
      return res.status(404).json({
        success: false,
        error: "User not found."
      });
    }

    user.name = name;
    saveUsers(users);

    recordActivity(user.id, "profile_updated");

    res.json({
      success: true,
      message: "Name updated successfully.",
      name
    });

  } catch (error) {
    console.error("Profile Name Error:", error);
    res.status(500).json({
      success: false,
      error: "Unable to update name."
    });
  }
});

// --------------------------------------------------
// CHANGE PASSWORD
// --------------------------------------------------

app.post("/api/profile/change-password", requireAuth, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;

    if (
      typeof currentPassword !== "string" ||
      typeof newPassword !== "string"
    ) {
      return res.status(400).json({
        success: false,
        error: "Please enter both passwords."
      });
    }

    if (newPassword.length < 8 || newPassword.length > 128) {
      return res.status(400).json({
        success: false,
        error: "New password must be 8 to 128 characters."
      });
    }

    const users = getUsers();
    const index = users.findIndex(
      u => u.id === req.session.userId
    );

    if (index === -1) {
      return res.status(404).json({
        success: false,
        error: "User not found."
      });
    }

    const user = users[index];

    if (!(await bcrypt.compare(currentPassword, user.password))) {
      return res.status(400).json({
        success: false,
        error: "Current password is incorrect."
      });
    }

    if (await bcrypt.compare(newPassword, user.password)) {
      return res.status(400).json({
        success: false,
        error: "New password must be different."
      });
    }

    user.password = await bcrypt.hash(newPassword, 12);
    saveUsers(users);

    req.session.regenerate(err => {
      if (err) {
        return res.status(500).json({
          success: false,
          error: "Password changed. Please login again."
        });
      }

      req.session.userId = user.id;

      req.session.save(saveError => {
        if (saveError) {
          return res.status(500).json({
            success: false,
            error: "Password changed. Please login again."
          });
        }

        recordActivity(user.id, "password_changed");

        res.json({
          success: true,
          message: "Password changed successfully."
        });
      });
    });

  } catch (error) {
    console.error("Change Password Error:", error);
    res.status(500).json({
      success: false,
      error: "Unable to change password."
    });
  }
});

// --------------------------------------------------
// LOGOUT
// --------------------------------------------------

app.post("/api/logout", (req, res) => {
  if (req.session?.userId) {
    recordActivity(req.session.userId, "logout");
  }

  req.session.destroy(() => {
    res.clearCookie("connect.sid");

    res.json({
      message: "Logged out successfully."
    });
  });
});

// --------------------------------------------------
// AI GENERATION
// --------------------------------------------------

app.post(
  "/api/generate",
  requireAuth,
  requireGenerationLimit,
  async (req, res) => {
    try {
      const { topic, language, type, details } = req.body;

      if (typeof topic !== "string" || !topic.trim()) {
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

      const usage = recordGeneration(req.generationUserId);

      recordActivity(req.generationUserId, "ai_generation", {
        tool: typeof type === "string"
          ? type
          : "General Content"
      });

      res.json({
        content: response.text,
        usage
      });

    } catch (error) {
      console.error("Gemini API Error:", error);
      res.status(500).json({
        error: "AI generation failed. Please try again."
      });
    }
  }
);

// --------------------------------------------------
// RAZORPAY CREATE ORDER
// --------------------------------------------------

app.post("/api/create-order", requireAuth, async (req, res) => {
  try {
    const { plan } = req.body;

    if (!plans[plan]) {
      return res.status(400).json({
        error: "Invalid plan selected."
      });
    }

    if (
      !process.env.RAZORPAY_KEY_ID ||
      !process.env.RAZORPAY_KEY_SECRET
    ) {
      return res.status(503).json({
        error: "Razorpay is not configured."
      });
    }

    const user = getUsers().find(
      u => u.id === req.session.userId
    );

    if (!user) {
      return res.status(404).json({
        error: "User not found."
      });
    }

    const order = await razorpay.orders.create({
      amount: plans[plan].amount,
      currency: "INR",
      receipt: "order_" + Date.now(),
      notes: {
        plan,
        userId: user.id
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

// --------------------------------------------------
// RAZORPAY VERIFY PAYMENT
// --------------------------------------------------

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

    if (!process.env.RAZORPAY_KEY_SECRET) {
      return res.status(503).json({
        success: false,
        error: "Razorpay configuration is missing."
      });
    }

    const expectedSignature = crypto
      .createHmac("sha256", process.env.RAZORPAY_KEY_SECRET)
      .update(razorpay_order_id + "|" + razorpay_payment_id)
      .digest("hex");

    const signatureValid =
      /^[a-f0-9]{64}$/i.test(razorpay_signature) &&
      expectedSignature.length === razorpay_signature.length &&
      crypto.timingSafeEqual(
        Buffer.from(expectedSignature),
        Buffer.from(razorpay_signature)
      );

    if (!signatureValid) {
      return res.status(400).json({
        success: false,
        error: "Payment signature verification failed."
      });
    }

    const order = await razorpay.orders.fetch(razorpay_order_id);
    const payment = await razorpay.payments.fetch(razorpay_payment_id);

    const selectedPlan = order.notes?.plan;

    if (
      order.notes?.userId !== req.session.userId ||
      !plans[selectedPlan] ||
      order.amount !== plans[selectedPlan].amount ||
      order.currency !== "INR" ||
      order.status !== "paid" ||
      payment.order_id !== order.id ||
      payment.status !== "captured" ||
      payment.amount !== order.amount ||
      payment.currency !== order.currency
    ) {
      return res.status(400).json({
        success: false,
        error: "Payment details could not be verified."
      });
    }

    const users = getUsers();
    const userIndex = users.findIndex(
      u => u.id === req.session.userId
    );

    if (userIndex === -1) {
      return res.status(404).json({
        success: false,
        error: "User not found."
      });
    }

    const user = users[userIndex];

    if (!Array.isArray(user.paymentHistory)) {
      user.paymentHistory = [];
    }

    const existingPayment = users.some(u =>
      Array.isArray(u.paymentHistory) &&
      u.paymentHistory.some(
        p => p.paymentId === razorpay_payment_id
      )
    );

    if (existingPayment) {
      const sameUser = user.paymentHistory.some(
        p => p.paymentId === razorpay_payment_id
      );

      if (sameUser) {
        return res.json({
          success: true,
          message: "This payment is already recorded.",
          plan: user.plan,
          subscriptionExpiresAt: user.subscriptionExpiresAt || null
        });
      }

      return res.status(409).json({
        success: false,
        error: "This payment has already been used."
      });
    }

    const startDate = new Date();
    const expiryDate = new Date(
      startDate.getTime() + PLAN_DURATION_MS
    );

    user.plan = selectedPlan;
    user.subscriptionStatus = "active";
    user.subscriptionStartedAt = startDate.toISOString();
    user.subscriptionExpiresAt = expiryDate.toISOString();
    user.razorpayPaymentId = razorpay_payment_id;

    user.paymentHistory.push({
      paymentId: razorpay_payment_id,
      orderId: razorpay_order_id,
      plan: selectedPlan,
      amount: order.amount / 100,
      currency: order.currency,
      status: "captured",
      paidAt: startDate.toISOString()
    });

    saveUsers(users);

    recordActivity(user.id, "payment_verified", {
      plan: selectedPlan,
      amount: order.amount / 100
    });

    res.json({
      success: true,
      message: "Premium activated successfully for 30 days.",
      plan: selectedPlan,
      subscriptionExpiresAt: user.subscriptionExpiresAt
    });

  } catch (error) {
    console.error("Payment Verification Error:", error);
    res.status(500).json({
      success: false,
      error: "Payment verification failed."
    });
  }
});

// --------------------------------------------------
// ADMIN USERS LIST
// --------------------------------------------------

app.get("/api/admin/users", requireAuth, requireAdmin, (req, res) => {
  try {
    const users = getUsers();

    const safeUsers = users.map(user => {
      updateUserSubscription(user);

      return {
        id: user.id,
        name: user.name || "Unknown",
        email: user.email || "",
        createdAt: user.createdAt || null,
        plan: getCurrentPlan(user),
        subscriptionStatus: user.subscriptionStatus || "inactive",
        subscriptionExpiresAt: user.subscriptionExpiresAt || null,
        accountStatus: user.accountStatus || "active",
        dailyGenerations: Number.isInteger(user.dailyGenerations)
          ? user.dailyGenerations
          : 0
      };
    });

    saveUsers(users);

    res.json({
      success: true,
      users: safeUsers
    });

  } catch (error) {
    console.error("Admin Users Error:", error);
    res.status(500).json({
      error: "Unable to load users."
    });
  }
});

// --------------------------------------------------
// ADMIN USER DETAILS
// --------------------------------------------------

app.get(
  "/api/admin/user-details/:userId",
  requireAuth,
  requireAdmin,
  (req, res) => {
    try {
      const users = getUsers();
      const user = users.find(
        u => u.id === req.params.userId
      );

      if (!user) {
        return res.status(404).json({
          success: false,
          error: "User not found."
        });
      }

      if (updateUserSubscription(user)) {
        saveUsers(users);
      }

      const activities = getActivities().filter(
        item => String(item.userId) === String(user.id)
      );

      const storedPayments = Array.isArray(user.paymentHistory)
        ? user.paymentHistory
        : [];

      const legacyPayments = activities
        .filter(item => item.event === "payment_verified")
        .map(item => ({
          paymentId: null,
          orderId: null,
          plan: item.details?.plan || "unknown",
          amount: Number.isFinite(item.details?.amount)
            ? item.details.amount
            : null,
          currency: "INR",
          status: "verified (legacy record)",
          paidAt: item.createdAt || item.timestamp || null
        }));

      const paymentHistory = [
        ...storedPayments,
        ...legacyPayments.filter(old =>
          !storedPayments.some(saved =>
            saved.paidAt === old.paidAt &&
            saved.plan === old.plan &&
            saved.amount === old.amount
          )
        )
      ].sort((a, b) =>
        new Date(b.paidAt || 0) - new Date(a.paidAt || 0)
      );

      const plan = getCurrentPlan(user);
      const limit = getDailyLimit(plan);

      res.json({
        success: true,
        user: {
          id: user.id,
          name: user.name || "Unknown",
          email: user.email || "",
          createdAt: user.createdAt || null,
          accountStatus: user.accountStatus || "active",
          accountStatusLog: Array.isArray(user.accountStatusLog)
            ? user.accountStatusLog
            : [],
          plan,
          subscriptionStatus: user.subscriptionStatus || "inactive",
          subscriptionStartedAt: user.subscriptionStartedAt || null,
          subscriptionExpiresAt: user.subscriptionExpiresAt || null,
          dailyUsageDate: user.dailyUsageDate || null,
          dailyGenerations: user.dailyGenerations || 0,
          dailyLimit: limit,
          remainingToday: Math.max(
            0,
            limit - (user.dailyGenerations || 0)
          ),
          paymentHistory,
          planChangeLog: Array.isArray(user.planChangeLog)
            ? user.planChangeLog
            : [],
          activities: activities.slice(0, 100).map(item => ({
            event: item.event,
            details: item.details || {},
            createdAt: item.createdAt || item.timestamp || null
          }))
        }
      });

    } catch (error) {
      console.error("User Details Error:", error);
      res.status(500).json({
        success: false,
        error: "Unable to load user details."
      });
    }
  }
);

// --------------------------------------------------
// ADMIN SUSPEND OR ACTIVATE USER
// --------------------------------------------------

app.post(
  "/api/admin/user-status",
  requireAuth,
  requireAdmin,
  (req, res) => {
    try {
      const { userId, status, reason } = req.body;

      if (!userId || !["active", "suspended"].includes(status)) {
        return res.status(400).json({
          success: false,
          error: "Invalid user or account status."
        });
      }

      if (
        typeof reason !== "string" ||
        reason.trim().length < 5 ||
        reason.trim().length > 300
      ) {
        return res.status(400).json({
          success: false,
          error: "Enter a reason between 5 and 300 characters."
        });
      }

      const users = getUsers();
      const user = users.find(u => u.id === userId);

      if (!user) {
        return res.status(404).json({
          success: false,
          error: "User not found."
        });
      }

      if (user.id === req.session.userId) {
        return res.status(400).json({
          success: false,
          error: "Admin cannot change their own account status."
        });
      }

      const oldStatus = user.accountStatus || "active";

      if (oldStatus === status) {
        return res.json({
          success: true,
          message: "User account is already " + status + ".",
          accountStatus: status
        });
      }

      user.accountStatus = status;

      if (!Array.isArray(user.accountStatusLog)) {
        user.accountStatusLog = [];
      }

      user.accountStatusLog.push({
        oldStatus,
        newStatus: status,
        reason: reason.trim(),
        changedAt: new Date().toISOString()
      });

      saveUsers(users);

      const event = status === "suspended"
        ? "account_suspended"
        : "account_activated";

      recordActivity(user.id, event, {
        accountStatus: status,
        reason: reason.trim()
      });

      // ADMIN ACTION LOG
      recordActivity(req.session.userId, "admin_action", {
        tool: status === "suspended"
          ? "suspend_user"
          : "activate_user",
        accountStatus: status,
        reason: reason.trim()
      });

      res.json({
        success: true,
        message: status === "suspended"
          ? "User account suspended successfully."
          : "User account activated successfully.",
        accountStatus: status
      });

    } catch (error) {
      console.error("Account Status Error:", error);
      res.status(500).json({
        success: false,
        error: "Unable to update account status."
      });
    }
  }
);

// --------------------------------------------------
// ADMIN DOWNGRADE USER
// --------------------------------------------------

app.post(
  "/api/admin/downgrade-user",
  requireAuth,
  requireAdmin,
  (req, res) => {
    try {
      const { userId, reason } = req.body;

      if (
        !userId ||
        typeof reason !== "string" ||
        reason.trim().length < 5 ||
        reason.trim().length > 300
      ) {
        return res.status(400).json({
          success: false,
          error: "Enter a reason between 5 and 300 characters."
        });
      }

      const users = getUsers();
      const user = users.find(u => u.id === userId);

      if (!user) {
        return res.status(404).json({
          success: false,
          error: "User not found."
        });
      }

      if (user.id === req.session.userId) {
        return res.status(400).json({
          success: false,
          error: "Admin cannot change their own plan here."
        });
      }

      const oldPlan = user.plan || "free";
      const oldStatus = user.subscriptionStatus || "inactive";

      const adminEmail = (process.env.ADMIN_EMAIL || "")
        .trim()
        .toLowerCase();

      if (!Array.isArray(user.planChangeLog)) {
        user.planChangeLog = [];
      }

      user.planChangeLog.push({
        oldPlan,
        newPlan: "free",
        oldStatus,
        newStatus: "inactive",
        reason: reason.trim(),
        changedBy: adminEmail,
        changedAt: new Date().toISOString()
      });

      user.plan = "free";
      user.subscriptionStatus = "inactive";
      user.subscriptionStartedAt = null;
      user.subscriptionExpiresAt = null;

      saveUsers(users);

      recordActivity(user.id, "plan_changed", {
        oldPlan,
        newPlan: "free",
        reason: reason.trim()
      });

      // ADMIN ACTION LOG
      recordActivity(req.session.userId, "admin_action", {
        tool: "downgrade_user",
        oldPlan,
        newPlan: "free",
        reason: reason.trim()
      });

      res.json({
        success: true,
        message: "User successfully moved to Free Plan."
      });

    } catch (error) {
      console.error("Plan Management Error:", error);
      res.status(500).json({
        success: false,
        error: "Unable to update user plan."
      });
    }
  }
);

// --------------------------------------------------
// ADMIN ADVANCED ANALYTICS
// --------------------------------------------------

app.get(
  "/api/admin/analytics",
  requireAuth,
  requireAdmin,
  (req, res) => {
    try {
      const users = getUsers();
      const activities = getActivities();
      const now = new Date();
      const months = [];

      for (let i = 5; i >= 0; i--) {
        const date = new Date(
          Date.UTC(
            now.getUTCFullYear(),
            now.getUTCMonth() - i,
            1
          )
        );

        months.push({
          key: date.toISOString().slice(0, 7),
          month: date.toLocaleDateString("en-IN", {
            month: "short",
            year: "2-digit",
            timeZone: "UTC"
          }),
          revenue: 0,
          users: 0
        });
      }

      const monthMap = new Map(
        months.map(item => [item.key, item])
      );

      let totalRevenue = 0;
      let monthlyRevenue = 0;
      let totalPayments = 0;

      users.forEach(user => {
        const payments = Array.isArray(user.paymentHistory)
          ? user.paymentHistory
          : [];

        payments.forEach(payment => {
          const amount = Number(payment.amount);

          if (
            payment.status !== "captured" ||
            !Number.isFinite(amount) ||
            amount <= 0 ||
            payment.currency !== "INR"
          ) {
            return;
          }

          const paidDate = new Date(payment.paidAt);

          if (Number.isNaN(paidDate.getTime())) {
            return;
          }

          totalRevenue += amount;
          totalPayments++;

          const month = monthMap.get(
            paidDate.toISOString().slice(0, 7)
          );

          if (month) {
            month.revenue += amount;
          }

          if (
            paidDate.getUTCFullYear() === now.getUTCFullYear() &&
            paidDate.getUTCMonth() === now.getUTCMonth()
          ) {
            monthlyRevenue += amount;
          }
        });
      });

      const averagePayment = totalPayments
        ? totalRevenue / totalPayments
        : 0;

      users.forEach(user => {
        if (!user.createdAt) return;

        const createdDate = new Date(user.createdAt);

        if (Number.isNaN(createdDate.getTime())) return;

        const month = monthMap.get(
          createdDate.toISOString().slice(0, 7)
        );

        if (month) month.users++;
      });

      const toolCounts = {};

      activities.forEach(activity => {
        if (activity.event !== "ai_generation") return;

        const tool =
          typeof activity.details?.tool === "string" &&
          activity.details.tool.trim()
            ? activity.details.tool.trim().slice(0, 80)
            : "Unknown Tool";

        toolCounts[tool] = (toolCounts[tool] || 0) + 1;
      });

      const toolUsage = Object.entries(toolCounts)
        .map(([tool, count]) => ({ tool, count }))
        .sort((a, b) => b.count - a.count)
        .slice(0, 8);

      res.json({
        success: true,
        totalRevenue: Number(totalRevenue.toFixed(2)),
        monthlyRevenue: Number(monthlyRevenue.toFixed(2)),
        totalPayments,
        averagePayment: Number(averagePayment.toFixed(2)),
        monthlyRevenueChart: months.map(item => ({
          month: item.month,
          revenue: Number(item.revenue.toFixed(2))
        })),
        userGrowthChart: months.map(item => ({
          date: item.month,
          users: item.users
        })),
        toolUsage
      });

    } catch (error) {
      console.error("Admin Analytics Error:", error);
      res.status(500).json({
        success: false,
        error: "Unable to load analytics data."
      });
    }
  }
);

// --------------------------------------------------
// ADMIN PAYMENT HISTORY WITH AUTOMATIC RECOVERY
// --------------------------------------------------

app.get(
  "/api/admin/payments",
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const users = getUsers();
      const payments = [];
      let recoveredCount = 0;

      for (const user of users) {
        if (!user.razorpayPaymentId) continue;

        if (!Array.isArray(user.paymentHistory)) {
          user.paymentHistory = [];
        }

        const alreadySaved = users.some(u =>
          Array.isArray(u.paymentHistory) &&
          u.paymentHistory.some(
            p => p.paymentId === user.razorpayPaymentId
          )
        );

        if (alreadySaved) continue;

        try {
          const payment = await razorpay.payments.fetch(
            user.razorpayPaymentId
          );

          if (
            payment.status !== "captured" ||
            payment.currency !== "INR" ||
            !payment.order_id
          ) {
            continue;
          }

          const order = await razorpay.orders.fetch(
            payment.order_id
          );

          const selectedPlan = order.notes?.plan;

          if (
            order.notes?.userId !== user.id ||
            !plans[selectedPlan] ||
            order.status !== "paid" ||
            order.id !== payment.order_id ||
            order.amount !== plans[selectedPlan].amount ||
            payment.amount !== order.amount ||
            payment.currency !== order.currency
          ) {
            continue;
          }

          const paidAt = payment.created_at
            ? new Date(payment.created_at * 1000).toISOString()
            : new Date().toISOString();

          user.paymentHistory.push({
            paymentId: payment.id,
            orderId: order.id,
            plan: selectedPlan,
            amount: payment.amount / 100,
            currency: payment.currency,
            status: "captured",
            paidAt
          });

          recoveredCount++;

          recordActivity(user.id, "payment_recovered", {
            plan: selectedPlan,
            amount: payment.amount / 100
          });

          recordActivity(req.session.userId, "admin_action", {
            tool: "payment_recovery",
            plan: selectedPlan,
            amount: payment.amount / 100
          });

        } catch (recoveryError) {
          console.error(
            "Payment Recovery Error:",
            user.id,
            recoveryError.message
          );
        }
      }

      if (recoveredCount > 0) {
        saveUsers(users);
      }

      users.forEach(user => {
        const history = Array.isArray(user.paymentHistory)
          ? user.paymentHistory
          : [];

        history.forEach(payment => {
          payments.push({
            paymentId: payment.paymentId || "—",
            orderId: payment.orderId || "—",
            userId: user.id,
            userName: user.name || "Unknown User",
            userEmail: user.email || "",
            plan: payment.plan || "unknown",
            amount: Number.isFinite(Number(payment.amount))
              ? Number(payment.amount)
              : 0,
            currency: payment.currency || "INR",
            status: payment.status || "unknown",
            paidAt: payment.paidAt || null
          });
        });
      });

      payments.sort((a, b) =>
        new Date(b.paidAt || 0) - new Date(a.paidAt || 0)
      );

      const requestedLimit = Number.parseInt(req.query.limit, 10);

      const limit = Number.isInteger(requestedLimit)
        ? Math.min(Math.max(requestedLimit, 1), 500)
        : 200;

      res.json({
        success: true,
        totalPayments: payments.length,
        recoveredPayments: recoveredCount,
        payments: payments.slice(0, limit)
      });

    } catch (error) {
      console.error("Admin Payment History Error:", error);
      res.status(500).json({
        success: false,
        error: "Unable to load payment history."
      });
    }
  }
);

// --------------------------------------------------
// ADMIN ACTIVITY LOG
// --------------------------------------------------

app.get(
  "/api/admin/activity",
  requireAuth,
  requireAdmin,
  (req, res) => {
    try {
      const users = getUsers();

      const userMap = new Map(
        users.map(user => [
          String(user.id),
          {
            name: user.name || "Unknown",
            email: user.email || ""
          }
        ])
      );

      const requestedLimit = Number.parseInt(req.query.limit, 10);

      const limit = Number.isInteger(requestedLimit)
        ? Math.min(Math.max(requestedLimit, 1), 500)
        : 200;

      const filterUserId = typeof req.query.userId === "string"
        ? req.query.userId
        : "";

      const activities = getActivities()
        .filter(item =>
          !filterUserId ||
          String(item.userId) === filterUserId
        )
        .slice(0, limit)
        .map(item => {
          const user = userMap.get(String(item.userId));

          let event = item.event || "activity";

          if (event === "generation") {
            event = "ai_generation";
          }

          if (event === "plan_downgrade") {
            event = "plan_changed";
          }

          const date = item.createdAt || item.timestamp || null;

          return {
            id: item.id,
            userId: item.userId || "",
            name: user?.name || "Unknown User",
            email: user?.email || "",
            userName: user?.name || "Unknown User",
            userEmail: user?.email || "",
            event,
            details: item.details || {},
            timestamp: date,
            createdAt: date
          };
        });

      res.json({
        success: true,
        totalReturned: activities.length,
        activities
      });

    } catch (error) {
      console.error("Admin Activity Error:", error);
      res.status(500).json({
        success: false,
        error: "Unable to load activity log."
      });
    }
  }
);

// --------------------------------------------------
// ADMIN STATISTICS
// --------------------------------------------------

app.get(
  "/api/admin/stats",
  requireAuth,
  requireAdmin,
  (req, res) => {
    try {
      const users = getUsers();
      const today = new Date().toISOString().slice(0, 10);

      let freeUsers = 0;
      let starterUsers = 0;
      let proUsers = 0;
      let activeSubscriptions = 0;
      let expiredSubscriptions = 0;
      let totalGenerationsToday = 0;

      users.forEach(user => {
        updateUserSubscription(user);

        const plan = getCurrentPlan(user);

        if (plan === "starter") {
          starterUsers++;
        } else if (plan === "pro") {
          proUsers++;
        } else {
          freeUsers++;
        }

        if (plan !== "free") {
          activeSubscriptions++;
        }

        if (user.subscriptionStatus === "expired") {
          expiredSubscriptions++;
        }

        if (user.dailyUsageDate === today) {
          totalGenerationsToday += Number.isInteger(user.dailyGenerations)
            ? user.dailyGenerations
            : 0;
        }
      });

      saveUsers(users);

      res.json({
        totalUsers: users.length,
        freeUsers,
        starterUsers,
        proUsers,
        activeSubscriptions,
        expiredSubscriptions,
        totalGenerationsToday
      });

    } catch (error) {
      console.error("Admin Stats Error:", error);
      res.status(500).json({
        error: "Unable to load admin statistics."
      });
    }
  }
);

// --------------------------------------------------
// PROTECTED PAGES
// --------------------------------------------------

app.get("/admin.html", requireAuth, requireAdmin, (req, res) => {
  res.sendFile(path.join(__dirname, "admin.html"));
});

app.get("/admin-user.html", requireAuth, requireAdmin, (req, res) => {
  res.sendFile(path.join(__dirname, "admin-user.html"));
});

app.get("/dashboard.html", requireAuth, (req, res) => {
  res.sendFile(path.join(__dirname, "dashboard.html"));
});

app.get("/profile.html", requireAuth, (req, res) => {
  res.sendFile(path.join(__dirname, "profile.html"));
});

// --------------------------------------------------
// STATIC FILES
// --------------------------------------------------

app.use(express.static(__dirname));

// --------------------------------------------------
// START SERVER
// --------------------------------------------------

app.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
});
