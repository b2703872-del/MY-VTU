
const express = require("express");
const cors = require("cors");
const admin = require("firebase-admin");
const bcrypt = require("bcryptjs");
const fs = require("fs");
const path = require("path");
require("dotenv").config();

const app = express();

app.use(cors());
app.use(express.json({ limit: "20kb" }));

// Firebase Admin connection
let firebaseConnected = false;
let firebaseError = null;

try {
  let serviceAccount;

  if (process.env.FIREBASE_SERVICE_ACCOUNT_JSON) {
    serviceAccount = JSON.parse(
      process.env.FIREBASE_SERVICE_ACCOUNT_JSON
    );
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
    throw new Error("Firebase credentials not configured");
  }

  if (!admin.apps.length) {
    admin.initializeApp({
      credential: admin.credential.cert(serviceAccount)
    });
  }

  firebaseConnected = true;
  console.log("Firebase connected successfully");

} catch (error) {
  firebaseError = error.message;
  console.error("Firebase connection failed:", error.message);
}

const db = () => admin.firestore();
const users = () => db().collection("users");

// Normalize Nigerian phone numbers
function normalizePhone(phone) {
  if (typeof phone !== "string") return null;

  const value = phone.replace(/\s+/g, "");

  if (/^\+234[789][01]\d{8}$/.test(value)) {
    return value;
  }

  if (/^0[789][01]\d{8}$/.test(value)) {
    return "+234" + value.substring(1);
  }

  return null;
}

// Verify Firebase login token
async function requireAuth(req, res, next) {
  try {
    if (!firebaseConnected) {
      return res.status(503).json({
        success: false,
        message: "Firebase is unavailable"
      });
    }

    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ")
      ? header.substring(7)
      : null;

    if (!token) {
      return res.status(401).json({
        success: false,
        message: "Authentication required"
      });
    }

    req.user = await admin.auth().verifyIdToken(token, true);
    next();

  } catch (error) {
    return res.status(401).json({
      success: false,
      message: "Invalid or expired login session"
    });
  }
}

// Verify PIN and enforce temporary lockout
async function verifyPurchasePin(uid, pin) {
  if (!/^\d{4}$/.test(String(pin || ""))) {
    return { success: false, message: "Enter your 4-digit PIN" };
  }

  const ref = users().doc(uid);
  const snapshot = await ref.get();

  if (!snapshot.exists) {
    return { success: false, message: "Account not found" };
  }

  const user = snapshot.data();

  if (!user.purchasePinHash) {
    return { success: false, message: "Purchase PIN has not been set" };
  }

  const lockedUntil = user.pinLockedUntil || 0;

  if (Date.now() < lockedUntil) {
    return {
      success: false,
      locked: true,
      message: "Too many incorrect attempts. Try again later."
    };
  }

  const correct = await bcrypt.compare(
    String(pin),
    user.purchasePinHash
  );

  if (!correct) {
    const attempts = (user.pinFailedAttempts || 0) + 1;
    const locked = attempts >= 5;

    await ref.update({
      pinFailedAttempts: locked ? 0 : attempts,
      pinLockedUntil: locked
        ? Date.now() + 15 * 60 * 1000
        : 0
    });

    return {
      success: false,
      locked,
      message: locked
        ? "Too many incorrect attempts. PIN locked for 15 minutes."
        : "Incorrect PIN"
    };
  }

  await ref.update({
    pinFailedAttempts: 0,
    pinLockedUntil: 0
  });

  return { success: true };
}

// Homepage
app.get("/", (req, res) => {
  res.json({
    success: true,
    message: "My VTU Backend is running"
  });
});

// Health check
app.get("/api/health", async (req, res) => {
  try {
    if (!firebaseConnected) {
      throw new Error(firebaseError || "Firebase is not connected");
    }

    await db().collection("_health_check").limit(1).get();

    res.json({
      success: true,
      service: "My VTU API",
      status: "online",
      firebase: true
    });

  } catch (error) {
    res.status(503).json({
      success: false,
      service: "My VTU API",
      status: "online",
      firebase: false
    });
  }
});

// REGISTER
// Requires a Firebase ID token obtained after SMS verification
app.post("/api/auth/register", async (req, res) => {
  try {
    if (!firebaseConnected) {
      return res.status(503).json({
        success: false,
        message: "Firebase is unavailable"
      });
    }

    const { idToken, fullName, password, pin } = req.body;

    if (!idToken || !fullName || !password || !pin) {
      return res.status(400).json({
        success: false,
        message: "All registration fields are required"
      });
    }

    if (fullName.trim().length < 2 || fullName.length > 100) {
      return res.status(400).json({
        success: false,
        message: "Enter a valid full name"
      });
    }

    if (password.length < 6 || password.length > 128) {
      return res.status(400).json({
        success: false,
        message: "Password must contain at least 6 characters"
      });
    }

    if (!/^\d{4}$/.test(String(pin))) {
      return res.status(400).json({
        success: false,
        message: "PIN must contain exactly 4 digits"
      });
    }

    const decoded = await admin.auth().verifyIdToken(idToken, true);
    const phoneNumber = normalizePhone(decoded.phone_number);

    if (!phoneNumber) {
      return res.status(400).json({
        success: false,
        message: "Verified Nigerian phone number required"
      });
    }

    const userRef = users().doc(decoded.uid);
    const existing = await userRef.get();

    if (existing.exists) {
      return res.status(409).json({
        success: false,
        message: "This account is already registered. Please log in."
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const purchasePinHash = await bcrypt.hash(String(pin), 12);

    await userRef.set({
      uid: decoded.uid,
      fullName: fullName.trim(),
      phoneNumber,
      passwordHash,
      purchasePinHash,
      pinFailedAttempts: 0,
      pinLockedUntil: 0,
      role: "customer",
      status: "active",
      createdAt: admin.firestore.FieldValue.serverTimestamp()
    });

    res.status(201).json({
      success: true,
      message: "My VTU account created successfully"
    });

  } catch (error) {
    console.error("Registration error:", error.message);

    res.status(500).json({
      success: false,
      message: "Registration failed. Please try again."
    });
  }
});

// LOGIN WITH PHONE NUMBER AND PASSWORD
app.post("/api/auth/login", async (req, res) => {
  try {
    if (!firebaseConnected) {
      return res.status(503).json({
        success: false,
        message: "Firebase is unavailable"
      });
    }

    const phoneNumber = normalizePhone(req.body.phone);
    const password = req.body.password;

    if (!phoneNumber || typeof password !== "string") {
      return res.status(400).json({
        success: false,
        message: "Enter a valid phone number and password"
      });
    }

    const result = await users()
      .where("phoneNumber", "==", phoneNumber)
      .limit(1)
      .get();

    if (result.empty) {
      return res.status(401).json({
        success: false,
        message: "Incorrect phone number or password"
      });
    }

    const userDoc = result.docs[0];
    const user = userDoc.data();

    if (user.status !== "active") {
      return res.status(403).json({
        success: false,
        message: "This account is unavailable"
      });
    }

    const correct = await bcrypt.compare(
      password,
      user.passwordHash
    );

    if (!correct) {
      return res.status(401).json({
        success: false,
        message: "Incorrect phone number or password"
      });
    }

    const customToken = await admin.auth().createCustomToken(
      userDoc.id
    );

    res.json({
      success: true,
      message: "Login successful",
      customToken
    });

  } catch (error) {
    console.error("Login error:", error.message);

    res.status(500).json({
      success: false,
      message: "Login failed. Please try again."
    });
  }
});

// VERIFY PURCHASE PIN
app.post("/api/pin/verify", requireAuth, async (req, res) => {
  try {
    const result = await verifyPurchasePin(
      req.user.uid,
      req.body.pin
    );

    if (!result.success) {
      return res.status(result.locked ? 423 : 400).json(result);
    }

    res.json({
      success: true,
      message: "PIN verified"
    });

  } catch (error) {
    console.error("PIN verification error:", error.message);

    res.status(500).json({
      success: false,
      message: "PIN verification failed"
    });
  }
});

// CHANGE PURCHASE PIN
app.post("/api/pin/change", requireAuth, async (req, res) => {
  try {
    const { currentPin, newPin } = req.body;

    if (!/^\d{4}$/.test(String(newPin || ""))) {
      return res.status(400).json({
        success: false,
        message: "New PIN must contain exactly 4 digits"
      });
    }

    const check = await verifyPurchasePin(
      req.user.uid,
      currentPin
    );

    if (!check.success) {
      return res.status(check.locked ? 423 : 400).json(check);
    }

    const newHash = await bcrypt.hash(String(newPin), 12);

    await users().doc(req.user.uid).update({
      purchasePinHash: newHash,
      pinFailedAttempts: 0,
      pinLockedUntil: 0,
      pinUpdatedAt: admin.firestore.FieldValue.serverTimestamp()
    });

    res.json({
      success: true,
      message: "Purchase PIN changed successfully"
    });

  } catch (error) {
    console.error("PIN change error:", error.message);

    res.status(500).json({
      success: false,
      message: "Could not change PIN"
    });
  }
});

// Vercel serverless export
module.exports = app;
    
