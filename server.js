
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

// =====================================
// FIREBASE ADMIN CONNECTION
// =====================================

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
const auth = () => admin.auth();

// =====================================
// PHONE NUMBER VALIDATION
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
// AUTHENTICATION MIDDLEWARE
// =====================================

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

    req.user = await auth().verifyIdToken(token, true);

    next();

  } catch (error) {
    return res.status(401).json({
      success: false,
      message: "Invalid or expired login session"
    });
  }
}

// =====================================
// PIN VERIFICATION
// =====================================

async function verifyPurchasePin(uid, pin) {
  if (!/^\d{4}$/.test(String(pin || ""))) {
    return {
      success: false,
      message: "Enter your 4-digit PIN"
    };
  }

  const ref = users().doc(uid);
  const snapshot = await ref.get();

  if (!snapshot.exists) {
    return {
      success: false,
      message: "Account not found"
    };
  }

  const user = snapshot.data();

  if (!user.purchasePinHash) {
    return {
      success: false,
      message: "Purchase PIN has not been set"
    };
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
        ? "PIN locked for 15 minutes"
        : "Incorrect PIN"
    };
  }

  await ref.update({
    pinFailedAttempts: 0,
    pinLockedUntil: 0
  });

  return { success: true };
}

// =====================================
// HOME AND HEALTH CHECK
// =====================================

app.get("/", (req, res) => {
  res.json({
    success: true,
    service: "My VTU API",
    status: "online"
  });
});

app.get("/api/health", async (req, res) => {
  try {
    if (!firebaseConnected) {
      throw new Error(firebaseError || "Firebase unavailable");
    }

    await db()
      .collection("_health_check")
      .limit(1)
      .get();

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

// =====================================
// CHECK EXISTING PHONE NUMBER
// =====================================

app.post("/api/auth/check-phone", async (req, res) => {
  try {
    const phoneNumber = normalizePhone(req.body.phone);

    if (!phoneNumber) {
      return res.status(400).json({
        success: false,
        message: "Enter a valid Nigerian phone number"
      });
    }

    const result = await users()
      .where("phoneNumber", "==", phoneNumber)
      .limit(1)
      .get();

    res.json({
      success: true,
      exists: !result.empty
    });

  } catch (error) {
    console.error("Phone check error:", error.message);

    res.status(500).json({
      success: false,
      message: "Could not check phone number"
    });
  }
});

// =====================================
// REGISTER
// No OTP and no purchase PIN
// =====================================

app.post("/api/auth/register", async (req, res) => {
  let createdUid = null;

  try {
    if (!firebaseConnected) {
      return res.status(503).json({
        success: false,
        message: "Firebase is unavailable"
      });
    }

    const { fullName, phone, password } = req.body;

    const phoneNumber = normalizePhone(phone);

    if (
      typeof fullName !== "string" ||
      typeof password !== "string" ||
      !phoneNumber
    ) {
      return res.status(400).json({
        success: false,
        message: "Enter your name, valid phone number and password"
      });
    }

    const cleanName = fullName.trim();

    if (cleanName.length < 2 || cleanName.length > 100) {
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

    const existing = await users()
      .where("phoneNumber", "==", phoneNumber)
      .limit(1)
      .get();

    if (!existing.empty) {
      return res.status(409).json({
        success: false,
        message: "Account already exists. Please log in."
      });
    }

    try {
      await auth().getUserByPhoneNumber(phoneNumber);

      return res.status(409).json({
        success: false,
        message: "Phone number already registered. Please log in."
      });

    } catch (error) {
      if (error.code !== "auth/user-not-found") {
        throw error;
      }
    }

    const firebaseUser = await auth().createUser({
      phoneNumber,
      displayName: cleanName,
      disabled: false
    });

    createdUid = firebaseUser.uid;

    const passwordHash = await bcrypt.hash(password, 12);

    await users().doc(createdUid).set({
      uid: createdUid,
      fullName: cleanName,
      phoneNumber,
      passwordHash,
      role: "customer",
      status: "active",
      walletBalance: 0,
      purchasePinHash: null,
      pinFailedAttempts: 0,
      pinLockedUntil: 0,
      createdAt: admin.firestore.FieldValue.serverTimestamp()
    });

    const customToken = await auth().createCustomToken(createdUid);

    res.status(201).json({
      success: true,
      message: "My VTU account created successfully",
      customToken
    });

  } catch (error) {
    console.error("Registration error:", error.message);

    if (createdUid) {
      try {
        await auth().deleteUser(createdUid);
      } catch (deleteError) {
        console.error("Account cleanup error:", deleteError.message);
      }
    }

    if (error.code === "auth/phone-number-already-exists") {
      return res.status(409).json({
        success: false,
        message: "Phone number already registered. Please log in."
      });
    }

    res.status(500).json({
      success: false,
      message: "Registration failed. Please try again."
    });
  }
});

// =====================================
// LOGIN WITH PHONE AND PASSWORD
// =====================================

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

    if (
      !phoneNumber ||
      typeof password !== "string"
    ) {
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

    const customToken = await auth().createCustomToken(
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

// =====================================
// RESET PASSWORD
// Requires verified Firebase phone login
// =====================================

app.post("/api/auth/reset-password", requireAuth, async (req, res) => {
  try {
    const { newPassword } = req.body;

    if (
      typeof newPassword !== "string" ||
      newPassword.length < 6 ||
      newPassword.length > 128
    ) {
      return res.status(400).json({
        success: false,
        message: "Password must contain at least 6 characters"
      });
    }

    // Only accept a Firebase phone-verified session.
    const provider = req.user.firebase &&
      req.user.firebase.sign_in_provider;

    if (provider !== "phone") {
      return res.status(403).json({
        success: false,
        message: "Please verify your phone number first"
      });
    }

    const verifiedPhone = normalizePhone(
      req.user.phone_number
    );

    if (!verifiedPhone) {
      return res.status(403).json({
        success: false,
        message: "Verified phone number is missing"
      });
    }

    const userRef = users().doc(req.user.uid);
    const userSnapshot = await userRef.get();

    if (!userSnapshot.exists) {
      return res.status(404).json({
        success: false,
        message: "My VTU account was not found"
      });
    }

    const user = userSnapshot.data();

    // Make sure the verified number belongs to this account.
    if (user.phoneNumber !== verifiedPhone) {
      return res.status(403).json({
        success: false,
        message: "Verified phone does not match this account"
      });
    }

    if (user.status !== "active") {
      return res.status(403).json({
        success: false,
        message: "This account is unavailable"
      });
    }

    const passwordHash = await bcrypt.hash(newPassword, 12);

    await userRef.update({
      passwordHash,
      passwordUpdatedAt:
        admin.firestore.FieldValue.serverTimestamp()
    });

    // Revoke existing Firebase refresh sessions.
    await auth().revokeRefreshTokens(req.user.uid);

    res.json({
      success: true,
      message: "Password reset successfully. Please log in again."
    });

  } catch (error) {
    console.error("Password reset error:", error.message);

    res.status(500).json({
      success: false,
      message: "Password reset failed. Please try again."
    });
  }
});

// =====================================
// VERIFY PURCHASE PIN
// =====================================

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

// =====================================
// CHANGE PURCHASE PIN
// =====================================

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

// =====================================
// SERVERLESS EXPORT FOR VERCEL
// =====================================

module.exports = app;
                      
