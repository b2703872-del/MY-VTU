
const express = require("express");
const cors = require("cors");
const admin = require("firebase-admin");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const axios = require("axios");
const nodemailer = require("nodemailer");
const path = require("path");
const fs = require("fs");
require("dotenv").config();

const app = express();

// =====================================
// MY VTU SERVER CONFIGURATION
// =====================================

app.use(cors());

app.use(express.json({
  limit: "20kb",
  verify: (req, res, buffer) => {
    req.rawBody = Buffer.from(buffer);
  }
}));

app.use(express.urlencoded({
  extended: true,
  limit: "20kb"
}));

app.use(express.static(__dirname));
// =====================================
// SERVER INFORMATION
// =====================================

const APP_NAME = "My VTU";
const APP_TIMEZONE = "Africa/Lagos";

console.log(`${APP_NAME} server is starting...`);

 // =====================================
 // SECTION 2 — FIREBASE CONNECTION
 // =====================================

let firebaseConnected = false;
let firebaseError = null;

try {
  let serviceAccount;

  if (process.env.FIREBASE_SERVICE_ACCOUNT_JSON) {
    serviceAccount = JSON.parse(
      process.env.FIREBASE_SERVICE_ACCOUNT_JSON
    );

    if (serviceAccount.private_key) {
      serviceAccount.private_key =
        serviceAccount.private_key.replace(/\\n/g, "\n");
    }

  } else {
    const keyPath = path.join(
      __dirname,
      "private",
      "firebase-admin.json"
    );

    if (fs.existsSync(keyPath)) {
      serviceAccount = require(keyPath);
    }
  }

  if (!serviceAccount) {
    throw new Error("Firebase credentials are missing");
  }

  if (!admin.apps.length) {
    admin.initializeApp({
      credential: admin.credential.cert(serviceAccount)
    });
  }

  firebaseConnected = true;
  console.log("My VTU Firebase connected successfully");

} catch (error) {
  firebaseError = error.message;
  console.error("Firebase connection error:", error.message);
}

// =====================================
// FIRESTORE DATABASE COLLECTIONS
// =====================================

const db = () => admin.firestore();
const auth = () => admin.auth();

const users = () => db().collection("users");
const admins = () => db().collection("admins");
const transactions = () => db().collection("transactions");
const payments = () => db().collection("paystackPayments");
const referrals = () => db().collection("referrals");
const sessions = () => db().collection("sessions");
const pendingRegistrations = () =>
  db().collection("pendingRegistrations");
const adminLogs = () => db().collection("adminLogs");

const FieldValue = admin.firestore.FieldValue;

 // =====================================
 // SECTION 3 — GENERAL SECURITY HELPERS
 // =====================================

function normalizePhone(phone) {
  if (typeof phone !== "string") return null;

  const value = phone.replace(/[\s-]/g, "");

  if (/^\+234[789][01]\d{8}$/.test(value)) {
    return value;
  }

  if (/^0[789][01]\d{8}$/.test(value)) {
    return "+234" + value.substring(1);
  }

  return null;
}

// =====================================
// EMAIL VALIDATION
// =====================================

function validEmail(email) {
  if (typeof email !== "string") return false;

  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(
    email.trim().toLowerCase()
  );
}

// =====================================
// PASSWORD HASHING
// =====================================

async function hashPassword(password) {
  return bcrypt.hash(password, 12);
}

async function verifyPassword(password, hash) {
  if (!hash) return false;

  return bcrypt.compare(password, hash);
}

// =====================================
// OTP SECURITY
// =====================================

function generateOtp() {
  return crypto.randomInt(100000, 1000000).toString();
}

function hashOtp(email, otp) {
  const secret =
    process.env.OTP_SECRET ||
    process.env.SESSION_SECRET;

  if (!secret) {
    throw new Error("OTP security secret is not configured");
  }

  return crypto
    .createHmac("sha256", secret)
    .update(email.trim().toLowerCase() + ":" + otp)
    .digest("hex");
}

// =====================================
// SECURE STRING COMPARISON
// =====================================

function safeCompare(first, second) {
  const a = Buffer.from(String(first || ""));
  const b = Buffer.from(String(second || ""));

  if (a.length !== b.length) return false;

  return crypto.timingSafeEqual(a, b);
}

// =====================================
// REFERRAL CODE GENERATOR
// =====================================

function makeReferralCode() {
  return "MYVTU" +
    crypto.randomBytes(4).toString("hex").toUpperCase();
}

// =====================================
// ADMIN ACTIVITY LOG
// =====================================

async function writeAdminLog(uid, action, details = {}) {
  await adminLogs().add({
    adminUid: uid,
    action,
    details,
    createdAt: FieldValue.serverTimestamp()
  });
  }
      
 // =====================================
 // SECTION 4 — EMAIL OTP SERVICE
 // =====================================

const emailTransporter = nodemailer.createTransport({
  service: "gmail",
  auth: {
    user: process.env.GMAIL_USER,
    pass: process.env.GMAIL_APP_PASSWORD
  }
});

// =====================================
// SEND REGISTRATION OTP
// =====================================

async function sendOtpEmail(email, otp, fullName) {
  if (
    !process.env.GMAIL_USER ||
    !process.env.GMAIL_APP_PASSWORD
  ) {
    throw new Error("Gmail email service is not configured");
  }

  return emailTransporter.sendMail({
    from: `"My VTU" <${process.env.GMAIL_USER}>`,
    to: email,
    subject: "Verify your My VTU account",
    text:
      `Hello ${fullName},\n\n` +
      `Your My VTU verification code is ${otp}.\n\n` +
      `This code expires in 5 minutes. ` +
      `Do not share it with anyone.\n\n` +
      `Thank you,\nMy VTU Team`,
    html: `
      <div style="font-family:Arial,sans-serif;max-width:500px;margin:auto;padding:25px;color:#222">
        <h2 style="color:#0759db">My VTU</h2>
        <p>Hello ${String(fullName).replace(/[&<>"']/g, "")},</p>
        <p>Your email verification code is:</p>
        <h1 style="letter-spacing:8px;color:#0759db">${otp}</h1>
        <p>This code expires in 5 minutes.</p>
        <p>Do not share this code with anyone.</p>
        <p>Thank you,<br>My VTU Team</p>
      </div>
    `
  });
}
  
 // =====================================
 // SECTION 5 — AUTHENTICATION MIDDLEWARE
 // =====================================

async function requireAuth(req, res, next) {
  try {
    if (!firebaseConnected) {
      return res.status(503).json({
        success: false,
        message: "Authentication service is unavailable"
      });
    }

    const header = req.headers.authorization || "";

    if (!header.startsWith("Bearer ")) {
      return res.status(401).json({
        success: false,
        message: "Please log in first"
      });
    }

    const token = header.substring(7);

    req.user = await auth().verifyIdToken(token, true);

    next();

  } catch (error) {
    console.error("Authentication error:", error.message);

    return res.status(401).json({
      success: false,
      message: "Your session is invalid or expired. Please log in again."
    });
  }
}

// =====================================
// SECTION 5 — SERVER HEALTH
// =====================================

app.get("/", (req, res) => {
  res.json({
    success: true,
    service: "My VTU",
    status: "online"
  });
});

app.get("/api/health", async (req, res) => {
  try {
    if (!firebaseConnected) {
      return res.status(503).json({
        success: false,
        server: "online",
        firebase: false
      });
    }

    await db().collection("_health_check").limit(1).get();

    return res.json({
      success: true,
      service: "My VTU",
      server: "online",
      firebase: "connected"
    });

  } catch (error) {
    console.error("Health check error:", error.message);

    return res.status(503).json({
      success: false,
      server: "online",
      firebase: "unavailable"
    });
  }
});
                             

async function requireAuth(req, res, next) {
  try {
    if (!firebaseConnected) {
      return res.status(503).json({
        success: false,
        message: "Authentication service unavailable"
      });
    }

    const header = req.headers.authorization || "";

    if (!header.startsWith("Bearer ")) {
      return res.status(401).json({
        success: false,
        message: "Please log in first"
      });
    }

    const token = header.substring(7);
    const tokenHash = crypto
      .createHash("sha256")
      .update(token)
      .digest("hex");

    const snapshot = await db()
      .collection("sessions")
      .doc(tokenHash)
      .get();

    if (!snapshot.exists) {
      return res.status(401).json({
        success: false,
        message: "Invalid or expired session"
      });
    }

    const session = snapshot.data();

    if (session.expiresAt <= Date.now()) {
      await snapshot.ref.delete();

      return res.status(401).json({
        success: false,
        message: "Your session has expired. Please log in again."
      });
    }

    req.user = { uid: session.uid };

    next();

  } catch (error) {
    console.error("Session verification error:", error.message);

    return res.status(401).json({
      success: false,
      message: "Session verification failed"
    });
  }
  }
        

 // =====================================
 // SECTION 6 — SECURE SESSION SYSTEM
 // =====================================

async function createSession(uid) {
  const token = crypto.randomBytes(32).toString("hex");

  const tokenHash = crypto
    .createHash("sha256")
    .update(token)
    .digest("hex");

  const expiresAt = Date.now() + (30 * 24 * 60 * 60 * 1000);

  await sessions().doc(tokenHash).set({
    uid,
    expiresAt,
    createdAt: FieldValue.serverTimestamp()
  });

  return token;
}

// =====================================
// LOG OUT CUSTOMER
// =====================================

app.post("/api/auth/logout", requireAuth, async (req, res) => {
  try {
    const header = req.headers.authorization || "";
    const token = header.substring(7);

    const tokenHash = crypto
      .createHash("sha256")
      .update(token)
      .digest("hex");

    await sessions().doc(tokenHash).delete();

    return res.json({
      success: true,
      message: "You have logged out successfully"
    });

  } catch (error) {
    console.error("Logout error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Could not log out"
    });
  }
});
                                  

// =====================================
// SECTION 7 — CUSTOMER REGISTRATION
// =====================================

function pendingRegistrationId(email) {
  return crypto
    .createHash("sha256")
    .update(email.trim().toLowerCase())
    .digest("hex");
}

// =====================================
// REGISTER CUSTOMER AND SEND EMAIL OTP
// =====================================

app.post("/api/auth/register", async (req, res) => {
  try {
    if (!firebaseConnected) {
      return res.status(503).json({
        success: false,
        message: "Registration service is unavailable"
      });
    }

    const {
      fullName,
      email,
      phoneNumber,
      password,
      confirmPassword,
      referralCode
    } = req.body;

    const cleanName =
      typeof fullName === "string" ? fullName.trim() : "";

    const cleanEmail =
      typeof email === "string"
        ? email.trim().toLowerCase()
        : "";

    const cleanPhone = normalizePhone(phoneNumber);

    if (
      cleanName.length < 2 ||
      cleanName.length > 80 ||
      !validEmail(cleanEmail) ||
      !cleanPhone ||
      typeof password !== "string" ||
      password.length < 8 ||
      password.length > 72
    ) {
      return res.status(400).json({
        success: false,
        message: "Please provide valid registration details"
      });
    }

    if (password !== confirmPassword) {
      return res.status(400).json({
        success: false,
        message: "Passwords do not match"
      });
    }

    const emailCheck = await users()
      .where("email", "==", cleanEmail)
      .limit(1)
      .get();

    if (!emailCheck.empty) {
      return res.status(409).json({
        success: false,
        message: "This email is already registered"
      });
    }

    const phoneCheck = await users()
      .where("phoneNumber", "==", cleanPhone)
      .limit(1)
      .get();

    if (!phoneCheck.empty) {
      return res.status(409).json({
        success: false,
        message: "This phone number is already registered"
      });
    }

    const pendingRef = pendingRegistrations().doc(
      pendingRegistrationId(cleanEmail)
    );

    const existingPending = await pendingRef.get();

    if (existingPending.exists) {
      const pending = existingPending.data();

      if (
        pending.resendAt &&
        Date.now() - pending.resendAt < 60000
      ) {
        return res.status(429).json({
          success: false,
          message: "Please wait one minute before requesting another code"
        });
      }
    }

    const otp = generateOtp();
    const otpHash = hashOtp(cleanEmail, otp);
    const passwordHash = await hashPassword(password);

    await pendingRef.set({
      fullName: cleanName,
      email: cleanEmail,
      phoneNumber: cleanPhone,
      passwordHash,
      otpHash,
      referralCode:
        typeof referralCode === "string"
          ? referralCode.trim().toUpperCase()
          : "",
      expiresAt: Date.now() + (5 * 60 * 1000),
      attempts: 0,
      resendAt: Date.now(),
      createdAt: FieldValue.serverTimestamp()
    });

    try {
      await sendOtpEmail(cleanEmail, otp, cleanName);
    } catch (emailError) {
      await pendingRef.delete();

      console.error(
        "Registration email error:",
        emailError.message
      );

      return res.status(503).json({
        success: false,
        message: "We could not send your verification email. Please try again later."
      });
    }

    return res.status(200).json({
      success: true,
      message: "A verification code has been sent to your email"
    });

  } catch (error) {
    console.error("Registration error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Registration could not be started"
    });
  }
});
      

// =====================================
// SECTION 8 — VERIFY EMAIL AND CREATE ACCOUNT
// =====================================

app.post("/api/auth/verify-otp", async (req, res) => {
  let createdUid = null;

  try {
    if (!firebaseConnected) {
      return res.status(503).json({
        success: false,
        message: "Verification service is unavailable"
      });
    }

    const email =
      typeof req.body.email === "string"
        ? req.body.email.trim().toLowerCase()
        : "";

    const otp =
      typeof req.body.otp === "string"
        ? req.body.otp.trim()
        : "";

    if (!validEmail(email) || !/^\d{6}$/.test(otp)) {
      return res.status(400).json({
        success: false,
        message: "Enter your email and valid six-digit code"
      });
    }

    const pendingRef = pendingRegistrations().doc(
      pendingRegistrationId(email)
    );

    const pendingSnapshot = await pendingRef.get();

    if (!pendingSnapshot.exists) {
      return res.status(404).json({
        success: false,
        message: "Registration not found. Please register again."
      });
    }

    const pending = pendingSnapshot.data();

    if (Date.now() > pending.expiresAt) {
      await pendingRef.delete();

      return res.status(400).json({
        success: false,
        message: "Your verification code has expired. Please register again."
      });
    }

    if (pending.attempts >= 5) {
      await pendingRef.delete();

      return res.status(429).json({
        success: false,
        message: "Too many incorrect attempts. Please register again."
      });
    }

    const submittedHash = hashOtp(email, otp);

    if (!safeCompare(pending.otpHash, submittedHash)) {
      const attempts = pending.attempts + 1;

      if (attempts >= 5) {
        await pendingRef.delete();
      } else {
        await pendingRef.update({ attempts });
      }

      return res.status(400).json({
        success: false,
        message: "Incorrect verification code"
      });
    }

    const emailCheck = await users()
      .where("email", "==", email)
      .limit(1)
      .get();

    const phoneCheck = await users()
      .where("phoneNumber", "==", pending.phoneNumber)
      .limit(1)
      .get();

    if (!emailCheck.empty || !phoneCheck.empty) {
      await pendingRef.delete();

      return res.status(409).json({
        success: false,
        message: "This email or phone number is already registered"
      });
    }

    const newUser = await auth().createUser({
      email: pending.email,
      phoneNumber: pending.phoneNumber,
      displayName: pending.fullName,
      emailVerified: true,
      disabled: false
    });

    createdUid = newUser.uid;

    const referralCode = makeReferralCode();

    await users().doc(createdUid).set({
      uid: createdUid,
      fullName: pending.fullName,
      email: pending.email,
      phoneNumber: pending.phoneNumber,
      passwordHash: pending.passwordHash,
      referralCode,
      referredBy: pending.referralCode || null,
      walletBalance: 0,
      status: "active",
      emailVerified: true,
      createdAt: FieldValue.serverTimestamp()
    });

    const token = await createSession(createdUid);

    await pendingRef.delete();

    return res.status(201).json({
      success: true,
      message: "Your My VTU account has been created successfully",
      token,
      user: {
        uid: createdUid,
        fullName: pending.fullName,
        email: pending.email,
        phoneNumber: pending.phoneNumber,
        referralCode
      }
    });

  } catch (error) {
    console.error("OTP verification error:", error.message);

    if (createdUid) {
      try {
        await users().doc(createdUid).delete();
        await auth().deleteUser(createdUid);
      } catch (cleanupError) {
        console.error(
          "Account cleanup error:",
          cleanupError.message
        );
      }
    }

    return res.status(500).json({
      success: false,
      message: "Account verification could not be completed"
    });
  }
});
        

// =====================================
// SECTION 9 — RESEND EMAIL OTP
// =====================================

app.post("/api/auth/resend-otp", async (req, res) => {
  try {
    if (!firebaseConnected) {
      return res.status(503).json({
        success: false,
        message: "Verification service is unavailable"
      });
    }

    const email =
      typeof req.body.email === "string"
        ? req.body.email.trim().toLowerCase()
        : "";

    if (!validEmail(email)) {
      return res.status(400).json({
        success: false,
        message: "Enter a valid email address"
      });
    }

    const pendingRef = pendingRegistrations().doc(
      pendingRegistrationId(email)
    );

    const snapshot = await pendingRef.get();

    if (!snapshot.exists) {
      return res.status(404).json({
        success: false,
        message: "Registration not found. Please register again."
      });
    }

    const pending = snapshot.data();

    if (Date.now() - pending.resendAt < 60000) {
      return res.status(429).json({
        success: false,
        message: "Please wait one minute before requesting another code"
      });
    }

    const otp = generateOtp();

    await pendingRef.update({
      otpHash: hashOtp(email, otp),
      expiresAt: Date.now() + (5 * 60 * 1000),
      attempts: 0,
      resendAt: Date.now()
    });

    try {
      await sendOtpEmail(email, otp, pending.fullName);
    } catch (emailError) {
      console.error(
        "Resend email error:",
        emailError.message
      );

      return res.status(503).json({
        success: false,
        message: "Could not send a new verification email"
      });
    }

    return res.json({
      success: true,
      message: "A new verification code has been sent to your email"
    });

  } catch (error) {
    console.error("Resend OTP error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Could not resend verification code"
    });
  }
});
      

// =====================================
// SECTION 10 — CUSTOMER LOGIN
// =====================================

app.post("/api/auth/login", async (req, res) => {
  try {
    if (!firebaseConnected) {
      return res.status(503).json({
        success: false,
        message: "Login service is unavailable"
      });
    }

    const phoneNumber = normalizePhone(req.body.phoneNumber);
    const password = req.body.password;

    if (
      !phoneNumber ||
      typeof password !== "string" ||
      password.length < 1 ||
      password.length > 72
    ) {
      return res.status(400).json({
        success: false,
        message: "Enter a valid phone number and password"
      });
    }

    const snapshot = await users()
      .where("phoneNumber", "==", phoneNumber)
      .limit(1)
      .get();

    if (snapshot.empty) {
      return res.status(401).json({
        success: false,
        message: "Incorrect phone number or password"
      });
    }

    const userDoc = snapshot.docs[0];
    const user = userDoc.data();

    if (user.status !== "active") {
      return res.status(403).json({
        success: false,
        message: "Your account is currently unavailable. Please contact support."
      });
    }

    const passwordCorrect = await verifyPassword(
      password,
      user.passwordHash
    );

    if (!passwordCorrect) {
      return res.status(401).json({
        success: false,
        message: "Incorrect phone number or password"
      });
    }

    const token = await createSession(userDoc.id);

    return res.json({
      success: true,
      message: "Login successful",
      token,
      user: {
        uid: userDoc.id,
        fullName: user.fullName,
        email: user.email,
        phoneNumber: user.phoneNumber,
        referralCode: user.referralCode
      }
    });

  } catch (error) {
    console.error("Login error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Login could not be completed"
    });
  }
});
      

// =====================================
// SECTION 11 — CUSTOMER PROFILE
// =====================================

app.get("/api/user/profile", requireAuth, async (req, res) => {
  try {
    const userSnapshot = await users()
      .doc(req.user.uid)
      .get();

    if (!userSnapshot.exists) {
      return res.status(404).json({
        success: false,
        message: "Customer account not found"
      });
    }

    const user = userSnapshot.data();

    if (user.status !== "active") {
      return res.status(403).json({
        success: false,
        message: "Your account is unavailable"
      });
    }

    return res.json({
      success: true,
      user: {
        uid: userSnapshot.id,
        fullName: user.fullName,
        email: user.email,
        phoneNumber: user.phoneNumber,
        referralCode: user.referralCode,
        emailVerified: user.emailVerified,
        status: user.status,
        createdAt: user.createdAt || null
      }
    });

  } catch (error) {
    console.error("Profile error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Could not load your profile"
    });
  }
});
      

// =====================================
// SECTION 12 — CUSTOMER WALLET BALANCE
// =====================================

app.get("/api/wallet/balance", requireAuth, async (req, res) => {
  try {
    const userSnapshot = await users()
      .doc(req.user.uid)
      .get();

    if (!userSnapshot.exists) {
      return res.status(404).json({
        success: false,
        message: "Customer account not found"
      });
    }

    const user = userSnapshot.data();

    if (user.status !== "active") {
      return res.status(403).json({
        success: false,
        message: "Your account is unavailable"
      });
    }

    const balance = Number(user.walletBalance || 0);

    if (!Number.isFinite(balance) || balance < 0) {
      console.error("Invalid wallet balance for:", req.user.uid);

      return res.status(500).json({
        success: false,
        message: "Wallet balance is temporarily unavailable"
      });
    }

    return res.json({
      success: true,
      currency: "NGN",
      balance
    });

  } catch (error) {
    console.error("Wallet balance error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Could not load wallet balance"
    });
  }
});
        

// =====================================
// SECTION 13 — CUSTOMER TRANSACTION HISTORY
// =====================================

app.get("/api/transactions", requireAuth, async (req, res) => {
  try {
    const snapshot = await transactions()
      .where("uid", "==", req.user.uid)
      .limit(50)
      .get();

    const records = snapshot.docs.map(doc => {
      const transaction = doc.data();

      return {
        id: doc.id,
        type: transaction.type || "transaction",
        description: transaction.description || "",
        amount: Number(transaction.amount || 0),
        status: transaction.status || "pending",
        reference: transaction.reference || "",
        createdAt: transaction.createdAt || null
      };
    });

    records.sort((a, b) => {
      const timeA = a.createdAt?.toMillis
        ? a.createdAt.toMillis()
        : 0;

      const timeB = b.createdAt?.toMillis
        ? b.createdAt.toMillis()
        : 0;

      return timeB - timeA;
    });

    return res.json({
      success: true,
      count: records.length,
      transactions: records
    });

  } catch (error) {
    console.error("Transaction history error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Could not load transaction history"
    });
  }
});
    

// =====================================
// SECTION 14 — PAYSTACK FUNDING
// =====================================

app.post("/api/wallet/fund", requireAuth, async (req, res) => {
  try {
    const amount = Number(req.body.amount);

    if (
      !Number.isFinite(amount) ||
      !Number.isInteger(amount) ||
      amount < 500 ||
      amount > 500000
    ) {
      return res.status(400).json({
        success: false,
        message: "Funding amount must be between ₦500 and ₦500,000"
      });
    }

    if (!process.env.PAYSTACK_SECRET_KEY) {
      return res.status(503).json({
        success: false,
        message: "Wallet funding is temporarily unavailable"
      });
    }

    const userSnapshot = await users()
      .doc(req.user.uid)
      .get();

    if (!userSnapshot.exists) {
      return res.status(404).json({
        success: false,
        message: "Customer account not found"
      });
    }

    const user = userSnapshot.data();

    if (user.status !== "active" || !user.emailVerified) {
      return res.status(403).json({
        success: false,
        message: "Your account cannot make payments"
      });
    }

    const reference =
      "MYVTU_" + crypto.randomBytes(16).toString("hex");

    const callbackUrl = process.env.APP_BASE_URL
      ? process.env.APP_BASE_URL.replace(/\/+$/, "") + "/payment-callback.html"
      : undefined;

    const paymentData = {
      email: user.email,
      amount: amount * 100,
      reference,
      metadata: {
        uid: req.user.uid,
        purpose: "wallet_funding",
        amountNaira: amount
      }
    };

    if (callbackUrl) {
      paymentData.callback_url = callbackUrl;
    }

    const response = await axios.post(
      "https://api.paystack.co/transaction/initialize",
      paymentData,
      {
        headers: {
          Authorization: `Bearer ${process.env.PAYSTACK_SECRET_KEY}`,
          "Content-Type": "application/json"
        },
        timeout: 20000
      }
    );

    if (
      !response.data.status ||
      !response.data.data.authorization_url
    ) {
      throw new Error("Paystack did not return a payment link");
    }

    await payments().doc(reference).set({
      uid: req.user.uid,
      reference,
      amount,
      amountKobo: amount * 100,
      status: "pending",
      createdAt: FieldValue.serverTimestamp()
    });

    return res.json({
      success: true,
      message: "Payment initialized",
      reference,
      authorizationUrl: response.data.data.authorization_url
    });

  } catch (error) {
    console.error(
      "Wallet funding initialization error:",
      error.response?.data || error.message
    );

    return res.status(500).json({
      success: false,
      message: "Could not initialize wallet funding"
    });
  }
});
  

// =====================================
// SECTION 15 — VERIFY PAYSTACK PAYMENT
// =====================================

app.post("/api/wallet/verify", requireAuth, async (req, res) => {
  try {
    const reference =
      typeof req.body.reference === "string"
        ? req.body.reference.trim()
        : "";

    if (!reference || reference.length > 100) {
      return res.status(400).json({
        success: false,
        message: "A valid payment reference is required"
      });
    }

    if (!process.env.PAYSTACK_SECRET_KEY) {
      return res.status(503).json({
        success: false,
        message: "Payment verification is unavailable"
      });
    }

    const paymentRef = payments().doc(reference);
    const paymentSnapshot = await paymentRef.get();

    if (!paymentSnapshot.exists) {
      return res.status(404).json({
        success: false,
        message: "Payment record not found"
      });
    }

    const payment = paymentSnapshot.data();

    if (payment.uid !== req.user.uid) {
      return res.status(403).json({
        success: false,
        message: "You cannot verify another customer's payment"
      });
    }

    if (payment.status === "success") {
      return res.json({
        success: true,
        message: "This payment has already been credited"
      });
    }

    if (payment.status !== "pending") {
      return res.status(400).json({
        success: false,
        message: "This payment cannot be verified"
      });
    }

    const response = await axios.get(
      `https://api.paystack.co/transaction/verify/${encodeURIComponent(reference)}`,
      {
        headers: {
          Authorization: `Bearer ${process.env.PAYSTACK_SECRET_KEY}`
        },
        timeout: 20000
      }
    );

    const result = response.data.data;

    if (
      !response.data.status ||
      result.status !== "success" ||
      result.currency !== "NGN" ||
      Number(result.amount) !== Number(payment.amountKobo) ||
      result.reference !== reference
    ) {
      return res.status(400).json({
        success: false,
        message: "Payment has not been confirmed"
      });
    }

    const userRef = users().doc(req.user.uid);
    const transactionRef = transactions().doc(reference);

    const credited = await db().runTransaction(async (tx) => {
      const freshPayment = await tx.get(paymentRef);
      const freshUser = await tx.get(userRef);

      if (!freshPayment.exists || !freshUser.exists) {
        throw new Error("Payment or customer record not found");
      }

      const currentPayment = freshPayment.data();
      const currentUser = freshUser.data();

      if (currentPayment.uid !== req.user.uid) {
        throw new Error("Payment ownership could not be verified");
      }

      if (currentPayment.status === "success") {
        return false;
      }

      if (currentPayment.status !== "pending") {
        throw new Error("Payment is no longer pending");
      }

      if (currentUser.status !== "active") {
        throw new Error("Customer account is not active");
      }

      const oldBalance = Number(currentUser.walletBalance || 0);

      if (!Number.isFinite(oldBalance) || oldBalance < 0) {
        throw new Error("Customer wallet balance is invalid");
      }

      const newBalance = oldBalance + Number(payment.amount);

      tx.update(userRef, {
        walletBalance: newBalance
      });

      tx.update(paymentRef, {
        status: "success",
        verifiedAt: FieldValue.serverTimestamp()
      });

      tx.set(transactionRef, {
        uid: req.user.uid,
        type: "wallet_funding",
        description: "Wallet funding",
        amount: Number(payment.amount),
        status: "success",
        reference,
        createdAt: FieldValue.serverTimestamp()
      });

      return true;
    });

    return res.json({
      success: true,
      message: credited
        ? "Payment verified and wallet credited successfully"
        : "This payment has already been credited"
    });

  } catch (error) {
    console.error(
      "Paystack verification error:",
      error.response?.data || error.message
    );

    return res.status(500).json({
      success: false,
      message: "Could not complete payment verification"
    });
  }
});
        

// =====================================
// SECTION 16 — PAYSTACK WEBHOOK
// =====================================

app.post("/api/paystack/webhook", async (req, res) => {
  try {
    const secret = process.env.PAYSTACK_SECRET_KEY;

    if (!secret) {
      return res.sendStatus(503);
    }

    const signature = req.headers["x-paystack-signature"];

    if (typeof signature !== "string") {
      return res.sendStatus(401);
    }

    const expectedSignature = crypto
      .createHmac("sha512", secret)
      .update(req.rawBody)
      .digest("hex");

    if (!safeCompare(signature, expectedSignature)) {
      return res.sendStatus(401);
    }

    const event = req.body;

    if (
      event.event !== "charge.success" ||
      !event.data ||
      !event.data.reference
    ) {
      return res.sendStatus(200);
    }

    const reference = String(event.data.reference);

    const paymentRef = payments().doc(reference);
    const paymentSnapshot = await paymentRef.get();

    if (!paymentSnapshot.exists) {
      return res.sendStatus(200);
    }

    const payment = paymentSnapshot.data();

    if (payment.status === "success") {
      return res.sendStatus(200);
    }

    if (
      payment.status !== "pending" ||
      event.data.status !== "success" ||
      event.data.currency !== "NGN" ||
      Number(event.data.amount) !== Number(payment.amountKobo)
    ) {
      return res.sendStatus(200);
    }

    const verifyResponse = await axios.get(
      `https://api.paystack.co/transaction/verify/${encodeURIComponent(reference)}`,
      {
        headers: {
          Authorization: `Bearer ${secret}`
        },
        timeout: 20000
      }
    );

    const verified = verifyResponse.data.data;

    if (
      !verifyResponse.data.status ||
      verified.status !== "success" ||
      verified.reference !== reference ||
      verified.currency !== "NGN" ||
      Number(verified.amount) !== Number(payment.amountKobo)
    ) {
      return res.sendStatus(200);
    }

    const userRef = users().doc(payment.uid);
    const transactionRef = transactions().doc(reference);

    await db().runTransaction(async (tx) => {
      const freshPayment = await tx.get(paymentRef);
      const freshUser = await tx.get(userRef);

      if (!freshPayment.exists || !freshUser.exists) {
        throw new Error("Payment or customer record not found");
      }

      const currentPayment = freshPayment.data();
      const currentUser = freshUser.data();

      if (currentPayment.status === "success") {
        return;
      }

      if (
        currentPayment.status !== "pending" ||
        currentUser.status !== "active"
      ) {
        throw new Error("Payment or account is not eligible");
      }

      const oldBalance = Number(currentUser.walletBalance || 0);

      if (!Number.isFinite(oldBalance) || oldBalance < 0) {
        throw new Error("Invalid wallet balance");
      }

      tx.update(userRef, {
        walletBalance: oldBalance + Number(payment.amount)
      });

      tx.update(paymentRef, {
        status: "success",
        verifiedAt: FieldValue.serverTimestamp()
      });

      tx.set(transactionRef, {
        uid: payment.uid,
        type: "wallet_funding",
        description: "Wallet funding",
        amount: Number(payment.amount),
        status: "success",
        reference,
        createdAt: FieldValue.serverTimestamp()
      });
    });

    return res.sendStatus(200);

  } catch (error) {
    console.error(
      "Paystack webhook error:",
      error.response?.data || error.message
    );

    return res.sendStatus(500);
  }
});
      

// =====================================
// SECTION 17 — SECURE WALLET DEBIT HELPER
// =====================================

async function debitWallet(uid, amount, details = {}) {
  if (
    typeof uid !== "string" ||
    !Number.isInteger(amount) ||
    amount <= 0
  ) {
    throw new Error("Invalid wallet debit request");
  }

  const userRef = users().doc(uid);
  const transactionRef = transactions().doc();

  const result = await db().runTransaction(async (tx) => {
    const userSnapshot = await tx.get(userRef);

    if (!userSnapshot.exists) {
      throw new Error("Customer account not found");
    }

    const user = userSnapshot.data();

    if (user.status !== "active") {
      throw new Error("Customer account is not active");
    }

    const balance = Number(user.walletBalance || 0);

    if (!Number.isFinite(balance) || balance < 0) {
      throw new Error("Invalid wallet balance");
    }

    if (balance < amount) {
      throw new Error("Insufficient wallet balance");
    }

    const newBalance = balance - amount;

    tx.update(userRef, {
      walletBalance: newBalance
    });

    tx.set(transactionRef, {
      uid,
      type: details.type || "purchase",
      description: details.description || "Service purchase",
      amount: -amount,
      status: "processing",
      reference: transactionRef.id,
      createdAt: FieldValue.serverTimestamp()
    });

    return {
      reference: transactionRef.id,
      previousBalance: balance,
      newBalance
    };
  });

  return result;
}
  

// =====================================
// SECTION 18 — SECURE WALLET REFUND HELPER
// =====================================

async function refundWallet(reference, reason = "Purchase failed") {
  if (typeof reference !== "string" || !reference.trim()) {
    throw new Error("A valid transaction reference is required");
  }

  const transactionRef = transactions().doc(reference);

  const result = await db().runTransaction(async (tx) => {
    const transactionSnapshot = await tx.get(transactionRef);

    if (!transactionSnapshot.exists) {
      throw new Error("Original transaction not found");
    }

    const transaction = transactionSnapshot.data();

    if (transaction.status === "refunded") {
      return {
        refunded: false,
        message: "This transaction has already been refunded"
      };
    }

    if (
      transaction.status !== "processing" ||
      !Number.isInteger(Math.abs(transaction.amount)) ||
      transaction.amount >= 0
    ) {
      throw new Error("This transaction cannot be refunded");
    }

    const uid = transaction.uid;
    const refundAmount = Math.abs(transaction.amount);
    const userRef = users().doc(uid);

    const userSnapshot = await tx.get(userRef);

    if (!userSnapshot.exists) {
      throw new Error("Customer account not found");
    }

    const user = userSnapshot.data();
    const balance = Number(user.walletBalance || 0);

    if (!Number.isFinite(balance) || balance < 0) {
      throw new Error("Invalid wallet balance");
    }

    tx.update(userRef, {
      walletBalance: balance + refundAmount
    });

    tx.update(transactionRef, {
      status: "refunded",
      refundReason: String(reason).slice(0, 200),
      refundedAt: FieldValue.serverTimestamp()
    });

    return {
      refunded: true,
      amount: refundAmount
    };
  });

  return result;
    }
                        

// =====================================
// SECTION 19 — COMPLETE TRANSACTION
// =====================================

async function completeWalletTransaction(reference, details = {}) {
  if (typeof reference !== "string" || !reference.trim()) {
    throw new Error("A valid transaction reference is required");
  }

  const transactionRef = transactions().doc(reference);

  const result = await db().runTransaction(async (tx) => {
    const snapshot = await tx.get(transactionRef);

    if (!snapshot.exists) {
      throw new Error("Transaction not found");
    }

    const transaction = snapshot.data();

    if (transaction.status === "success") {
      return {
        completed: false,
        message: "Transaction is already completed"
      };
    }

    if (transaction.status !== "processing") {
      throw new Error("Transaction cannot be completed");
    }

    tx.update(transactionRef, {
      status: "success",
      providerReference: details.providerReference || null,
      completedAt: FieldValue.serverTimestamp()
    });

    return {
      completed: true,
      reference
    };
  });

  return result;
}

// =====================================
// SECTION 20 — DATA REFERRAL REWARD
// =====================================

async function rewardDataReferrer(reference) {
  if (typeof reference !== "string" || !reference.trim()) {
    throw new Error("A valid transaction reference is required");
  }

  const purchaseRef = transactions().doc(reference);
  const rewardTransactionRef = transactions().doc();

  return db().runTransaction(async (tx) => {
    const purchaseSnapshot = await tx.get(purchaseRef);

    if (!purchaseSnapshot.exists) {
      throw new Error("Data purchase transaction not found");
    }

    const purchase = purchaseSnapshot.data();

    if (
      purchase.status !== "success" ||
      purchase.type !== "data"
    ) {
      throw new Error("Referral reward requires a successful data purchase");
    }

    if (purchase.referralRewarded === true) {
      return {
        rewarded: false,
        message: "Referral reward has already been processed"
      };
    }

    const purchaserRef = users().doc(purchase.uid);
    const purchaserSnapshot = await tx.get(purchaserRef);

    if (!purchaserSnapshot.exists) {
      throw new Error("Purchasing customer not found");
    }

    const referredBy = purchaserSnapshot.data().referredBy;

    if (!referredBy) {
      tx.update(purchaseRef, {
        referralRewarded: true
      });

      return {
        rewarded: false,
        message: "Customer was not referred"
      };
    }

    const referrerQuery = users()
      .where("referralCode", "==", referredBy)
      .limit(1);

    const referrerSnapshot = await tx.get(referrerQuery);

    if (referrerSnapshot.empty) {
      tx.update(purchaseRef, {
        referralRewarded: true
      });

      return {
        rewarded: false,
        message: "Referrer account was not found"
      };
    }

    const referrerDoc = referrerSnapshot.docs[0];
    const referrer = referrerDoc.data();

    if (
      referrerDoc.id === purchase.uid ||
      referrer.status !== "active"
    ) {
      tx.update(purchaseRef, {
        referralRewarded: true
      });

      return {
        rewarded: false,
        message: "Referral reward is not eligible"
      };
    }

    const balance = Number(referrer.walletBalance || 0);

    if (!Number.isFinite(balance) || balance < 0) {
      throw new Error("Referrer wallet balance is invalid");
    }

    tx.update(referrerDoc.ref, {
      walletBalance: balance + 10
    });

    tx.update(purchaseRef, {
      referralRewarded: true,
      referralRewardAmount: 10,
      referralRewardedAt: FieldValue.serverTimestamp()
    });

    tx.set(rewardTransactionRef, {
      uid: referrerDoc.id,
      type: "referral_reward",
      description: "Successful data purchase referral reward",
      amount: 10,
      status: "success",
      reference: rewardTransactionRef.id,
      relatedPurchase: reference,
      createdAt: FieldValue.serverTimestamp()
    });

    return {
      rewarded: true,
      amount: 10
    };
  });
                                           }
        

// =====================================
// SECTION 21 — SERVER STARTUP
// =====================================

// Vercel uses this exported Express application.
module.exports = app;

// Allow local testing when running with Node.js.
if (require.main === module) {
  const PORT = process.env.PORT || 3000;

  app.listen(PORT, () => {
    console.log(
      `My VTU server is running on port ${PORT}`
    );
  });
}
