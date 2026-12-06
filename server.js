
const express = require("express");
const cors = require("cors");
const admin = require("firebase-admin");
const bcrypt = require("bcryptjs");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
require("dotenv").config();

const app = express();

app.use(cors());

app.use(express.json({
  limit: "20kb",
  verify: (req, res, buf) => {
    req.rawBody = Buffer.from(buf);
  }
}));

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
const admins = () => db().collection("admins");
const transactions = () => db().collection("transactions");
const payments = () => db().collection("paystackPayments");
const referrals = () => db().collection("referrals");
const logs = () => db().collection("adminLogs");

const FieldValue = admin.firestore.FieldValue;

// =====================================
// GENERAL HELPERS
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

function makeReferralCode() {
  return "MYVTU" + crypto.randomBytes(4).toString("hex").toUpperCase();
}

function getPaystackCustomerEmail(user) {
  const phone = String(user.phoneNumber || "")
    .replace(/\D/g, "");

  if (!phone) {
    throw new Error("Customer phone number is missing");
  }

  return `customer-${phone}@myvtu.com.ng`;
}

async function paystackRequest(endpoint, method = "GET", body = null) {
  const secret = process.env.PAYSTACK_SECRET_KEY;

  if (!secret) {
    throw new Error("Paystack secret key is not configured");
  }

  const response = await fetch(
    "https://api.paystack.co" + endpoint,
    {
      method,
      headers: {
        Authorization: "Bearer " + secret,
        "Content-Type": "application/json"
      },
      ...(body ? { body: JSON.stringify(body) } : {})
    }
  );

  const result = await response.json();

  if (!response.ok || !result.status) {
    throw new Error(result.message || "Paystack request failed");
  }

  return result.data;
}

async function writeAdminLog(uid, action, details = {}) {
  await logs().add({
    adminUid: uid,
    action,
    details,
    createdAt: FieldValue.serverTimestamp()
  });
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
// ADMIN PERMISSIONS
// =====================================

const ALLOWED_PERMISSIONS = [
  "customers.view",
  "customers.manage",
  "transactions.view",
  "transactions.manage",
  "wallet.view",
  "wallet.manage",
  "reports.view",
  "referrals.view",
  "referrals.manage",
  "staff.view",
  "staff.manage",
  "vendors.view",
  "settings.manage"
];

async function requireAdmin(req, res, next) {
  try {
    const snapshot = await admins().doc(req.user.uid).get();

    if (!snapshot.exists) {
      return res.status(403).json({
        success: false,
        message: "Admin access required"
      });
    }

    const data = snapshot.data();

    if (data.status !== "active") {
      return res.status(403).json({
        success: false,
        message: "Admin account is unavailable"
      });
    }

    req.admin = {
      uid: req.user.uid,
      ...data
    };

    next();

  } catch (error) {
    console.error("Admin check error:", error.message);

    res.status(500).json({
      success: false,
      message: "Could not verify admin account"
    });
  }
}

function requirePermission(permission) {
  return (req, res, next) => {
    if (
      req.admin.role === "owner" ||
      (Array.isArray(req.admin.permissions) &&
       req.admin.permissions.includes(permission))
    ) {
      return next();
    }

    return res.status(403).json({
      success: false,
      message: "You do not have permission for this action"
    });
  };
}

// =====================================
// PURCHASE PIN VERIFICATION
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

    const { fullName, phone, password, referralCode } = req.body;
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

    let referrerUid = null;
    let cleanReferralCode = null;

    if (referralCode) {
      cleanReferralCode = String(referralCode)
        .trim()
        .toUpperCase();

      const referrerResult = await users()
        .where("referralCode", "==", cleanReferralCode)
        .limit(1)
        .get();

      if (!referrerResult.empty) {
        referrerUid = referrerResult.docs[0].id;
      }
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

    let referral = makeReferralCode();

    while (
      !(await users()
        .where("referralCode", "==", referral)
        .limit(1)
        .get()).empty
    ) {
      referral = makeReferralCode();
    }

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
      referralCode: referral,
      referredBy: referrerUid,
      createdAt: FieldValue.serverTimestamp()
    });

    if (referrerUid) {
      await referrals().doc(createdUid).set({
        referredUserId: createdUid,
        referrerUserId: referrerUid,
        referralCode: cleanReferralCode,
        rewardAmount: 10,
        status: "pending",
        createdAt: FieldValue.serverTimestamp()
      });
    }

    const customToken = await auth().createCustomToken(createdUid);

    res.status(201).json({
      success: true,
      message: "My VTU account created successfully",
      customToken,
      referralCode: referral
    });

  } catch (error) {
    console.error("Registration error:", error.message);

    if (createdUid) {
      try {
        await auth().deleteUser(createdUid);
        await users().doc(createdUid).delete();
      } catch (cleanupError) {
        console.error("Account cleanup error:", cleanupError.message);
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

    const customToken = await auth().createCustomToken(userDoc.id);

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

    const provider = req.user.firebase &&
      req.user.firebase.sign_in_provider;

    if (provider !== "phone") {
      return res.status(403).json({
        success: false,
        message: "Please verify your phone number first"
      });
    }

    const verifiedPhone = normalizePhone(req.user.phone_number);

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

    if (user.phoneNumber !== verifiedPhone || user.status !== "active") {
      return res.status(403).json({
        success: false,
        message: "Account verification failed"
      });
    }

    const passwordHash = await bcrypt.hash(newPassword, 12);

    await userRef.update({
      passwordHash,
      passwordUpdatedAt: FieldValue.serverTimestamp()
    });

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
      pinUpdatedAt: FieldValue.serverTimestamp()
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
// WALLET BALANCE
// =====================================

app.get("/api/wallet/balance", requireAuth, async (req, res) => {
  try {
    const snapshot = await users().doc(req.user.uid).get();

    if (!snapshot.exists) {
      return res.status(404).json({
        success: false,
        message: "Wallet account not found"
      });
    }

    res.json({
      success: true,
      balance: Number(snapshot.data().walletBalance || 0)
    });

  } catch (error) {
    console.error("Wallet balance error:", error.message);

    res.status(500).json({
      success: false,
      message: "Could not load wallet balance"
    });
  }
});

// =====================================
// PAYSTACK INITIALIZE WALLET FUNDING
// =====================================

app.post(
  "/api/payments/paystack/initialize",
  requireAuth,
  async (req, res) => {
    try {
      const amount = Number(req.body.amount);

      if (
        !Number.isFinite(amount) ||
        amount < 500 ||
        amount > 500000 ||
        !Number.isInteger(amount)
      ) {
        return res.status(400).json({
          success: false,
          message: "Funding amount must be between ₦500 and ₦500,000"
        });
      }

      const userSnapshot = await users().doc(req.user.uid).get();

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
          message: "Account is unavailable"
        });
      }

      const reference =
        "MYVTU_" + crypto.randomUUID().replace(/-/g, "");

      const callbackUrl = String(req.body.callback_url
, async (req, res) => {
  try {
    if (!requireFirebase(res)) return;

    const currentPassword = String(req.body.currentPassword || "");
    const newPassword = String(req.body.newPassword || "");

    if (newPassword.length < 8) {
      return res.status(400).json({
        success: false,
        message: "New password must contain at least 8 characters."
      });
    }

    const userRef = users().doc(req.uid);
    const userDoc = await userRef.get();

    if (!userDoc.exists) {
      return res.status(404).json({
        success: false,
        message: "User account not found."
      });
    }

    const user = userDoc.data();

    const matches = await bcrypt.compare(
      currentPassword,
      user.passwordHash || ""
    );

    if (!matches) {
      return res.status(401).json({
        success: false,
        message: "Current password is incorrect."
      });
    }

    const passwordHash = await bcrypt.hash(newPassword, 12);

    await userRef.update({
      passwordHash,
      passwordUpdatedAt: FieldValue.serverTimestamp()
    });

    return res.json({
      success: true,
      message: "Password changed successfully."
    });

  } catch (error) {
    console.error("Change password error:", error);

    return res.status(500).json({
      success: false,
      message: "Unable to change password."
    });
  }
});


// --------------------------------------------------
// WALLET BALANCE
// --------------------------------------------------

app.get("/api/wallet/balance", requireAuth, async (req, res) => {
  try {
    if (!requireFirebase(res)) return;

    const userDoc = await users().doc(req.uid).get();

    if (!userDoc.exists) {
      return res.status(404).json({
        success: false,
        message: "User account not found."
      });
    }

    const user = userDoc.data();

    return res.json({
      success: true,
      balance: Number(user.walletBalance || 0)
    });

  } catch (error) {
    console.error("Wallet balance error:", error);

    return res.status(500).json({
      success: false,
      message: "Unable to load wallet balance."
    });
  }
});


// --------------------------------------------------
// PAYSTACK CONFIGURATION
// --------------------------------------------------

const PAYSTACK_SECRET_KEY = process.env.PAYSTACK_SECRET_KEY;

async function verifyPaystackTransaction(reference) {
  if (!PAYSTACK_SECRET_KEY) {
    throw new Error("Paystack secret key is not configured.");
  }

  const response = await axios.get(
    `https://api.paystack.co/transaction/verify/${encodeURIComponent(reference)}`,
    {
      headers: {
        Authorization: `Bearer ${PAYSTACK_SECRET_KEY}`
      }
    }
  );

  return response.data;
}


// --------------------------------------------------
// INITIALIZE WALLET FUNDING
// --------------------------------------------------

app.post("/api/payments/paystack/initialize", requireAuth, async (req, res) => {
  try {
    if (!requireFirebase(res)) return;

    const amount = Number(req.body.amount);

    if (!Number.isFinite(amount) || amount < 500 || amount > 500000) {
      return res.status(400).json({
        success: false,
        message: "Funding amount must be between ₦500 and ₦500,000."
      });
    }

    if (!PAYSTACK_SECRET_KEY) {
      return res.status(500).json({
        success: false,
        message: "Payment service is not configured."
      });
    }

    const userDoc = await users().doc(req.uid).get();

    if (!userDoc.exists) {
      return res.status(404).json({
        success: false,
        message: "User account not found."
      });
    }

    const user = userDoc.data();
    const email = String(user.email || "").trim();

    if (!validEmail(email)) {
      return res.status(400).json({
        success: false,
        message: "A valid email address is required for wallet funding."
      });
    }

    const reference =
      "MYVTU_" + Date.now() + "_" +
      crypto.randomBytes(6).toString("hex");

    const paymentRef = payments().doc(reference);

    await paymentRef.set({
      uid: req.uid,
      email,
      amount,
      amountKobo: Math.round(amount * 100),
      reference,
      status: "pending",
      createdAt: FieldValue.serverTimestamp()
    });

    const response = await axios.post(
      "https://api.paystack.co/transaction/initialize",
      {
        email,
        amount: Math.round(amount * 100),
        reference,
        callback_url: `${process.env.APP_BASE_URL || ""}/wallet.html`,
        metadata: {
          uid: req.uid,
          purpose: "wallet_funding"
        }
      },
      {
        headers: {
          Authorization: `Bearer ${PAYSTACK_SECRET_KEY}`,
          "Content-Type": "application/json"
        }
      }
    );

    if (!response.data.status) {
      throw new Error("Paystack could not initialize payment.");
    }

    await paymentRef.update({
      accessCode: response.data.data.access_code
    });

    return res.json({
      success: true,
      authorization_url: response.data.data.authorization_url,
      reference
    });

  } catch (error) {
    console.error(
      "Paystack initialization error:",
      error.response?.data || error.message
    );

    return res.status(500).json({
      success: false,
      message: "Unable to start wallet funding. Please try again."
    });
  }
});
  

// --------------------------------------------------
// VERIFY PAYMENT AND CREDIT WALLET
// --------------------------------------------------

async function verifyAndCreditPayment(reference) {
  const result = await verifyPaystackTransaction(reference);

  if (!result.status || result.data.status !== "success") {
    throw new Error("Payment has not been confirmed as successful.");
  }

  const paymentRef = payments().doc(reference);
  const paymentDoc = await paymentRef.get();

  if (!paymentDoc.exists) {
    throw new Error("Payment reference was not found.");
  }

  const payment = paymentDoc.data();

  if (payment.status === "success") {
    return {
      alreadyCredited: true,
      amount: payment.amount
    };
  }

  if (
    Number(result.data.amount) !== Number(payment.amountKobo) ||
    result.data.reference !== reference ||
    result.data.metadata?.uid !== payment.uid
  ) {
    throw new Error("Payment details could not be verified.");
  }

  const userRef = users().doc(payment.uid);
  const transactionRef = transactions().doc(reference);

  await db.runTransaction(async (transaction) => {
    const freshPayment = await transaction.get(paymentRef);
    const freshUser = await transaction.get(userRef);

    if (!freshPayment.exists || !freshUser.exists) {
      throw new Error("Payment or customer account not found.");
    }

    if (freshPayment.data().status === "success") {
      return;
    }

    const currentBalance = Number(
      freshUser.data().walletBalance || 0
    );

    const newBalance = currentBalance + Number(payment.amount);

    transaction.update(userRef, {
      walletBalance: newBalance
    });

    transaction.update(paymentRef, {
      status: "success",
      verifiedAt: FieldValue.serverTimestamp()
    });

    transaction.set(transactionRef, {
      uid: payment.uid,
      type: "wallet_funding",
      amount: Number(payment.amount),
      status: "success",
      reference,
      description: "Wallet funding",
      createdAt: FieldValue.serverTimestamp()
    });
  });

  return {
    alreadyCredited: false,
    amount: payment.amount
  };
}


// --------------------------------------------------
// PAYSTACK RETURN VERIFICATION
// --------------------------------------------------

app.get("/api/payments/paystack/verify", requireAuth, async (req, res) => {
  try {
    const reference = String(req.query.reference || "").trim();

    if (!reference) {
      return res.status(400).json({
        success: false,
        message: "Payment reference is required."
      });
    }

    const paymentDoc = await payments().doc(reference).get();

    if (
      !paymentDoc.exists ||
      paymentDoc.data().uid !== req.uid
    ) {
      return res.status(404).json({
        success: false,
        message: "Payment record not found."
      });
    }

    const result = await verifyAndCreditPayment(reference);

    return res.json({
      success: true,
      message: result.alreadyCredited
        ? "This payment was already added to your wallet."
        : "Payment verified and wallet credited successfully.",
      amount: result.amount
    });

  } catch (error) {
    console.error("Payment verification error:", error.message);

    return res.status(400).json({
      success: false,
      message: "Payment could not be verified. Please contact support if you were debited."
    });
  }
});


// --------------------------------------------------
// PAYSTACK WEBHOOK
// --------------------------------------------------

app.post("/api/payments/paystack/webhook", async (req, res) => {
  try {
    if (!PAYSTACK_SECRET_KEY) {
      return res.sendStatus(503);
    }

    const signature = req.headers["x-paystack-signature"];

    const expectedSignature = crypto
      .createHmac("sha512", PAYSTACK_SECRET_KEY)
      .update(req.rawBody)
      .digest("hex");

    if (
      !signature ||
      !safeCompare(signature, expectedSignature)
    ) {
      return res.sendStatus(401);
    }

    const event = req.body;

    if (
      event.event === "charge.success" &&
      event.data?.reference
    ) {
      await verifyAndCreditPayment(
        String(event.data.reference)
      );
    }

    return res.sendStatus(200);

  } catch (error) {
    console.error("Paystack webhook error:", error.message);
    return res.sendStatus(500);
  }
});
  

// --------------------------------------------------
// CUSTOMER TRANSACTION HISTORY
// --------------------------------------------------

app.get("/api/transactions", requireAuth, async (req, res) => {
  try {
    if (!requireFirebase(res)) return;

    const snapshot = await transactions()
      .where("uid", "==", req.uid)
      .limit(100)
      .get();

    const records = snapshot.docs.map((doc) => ({
      id: doc.id,
      ...doc.data()
    }));

    records.sort((a, b) => {
      const dateA = a.createdAt?.toMillis
        ? a.createdAt.toMillis()
        : 0;
      const dateB = b.createdAt?.toMillis
        ? b.createdAt.toMillis()
        : 0;

      return dateB - dateA;
    });

    return res.json({
      success: true,
      transactions: records
    });

  } catch (error) {
    console.error("Transaction history error:", error);

    return res.status(500).json({
      success: false,
      message: "Unable to load transaction history."
    });
  }
});


// --------------------------------------------------
// CUSTOMER REFERRAL DETAILS
// --------------------------------------------------

app.get("/api/referrals", requireAuth, async (req, res) => {
  try {
    if (!requireFirebase(res)) return;

    const userDoc = await users().doc(req.uid).get();

    if (!userDoc.exists) {
      return res.status(404).json({
        success: false,
        message: "User account not found."
      });
    }

    const user = userDoc.data();

    const snapshot = await referrals()
      .where("referrerUid", "==", req.uid)
      .get();

    const referralRecords = snapshot.docs.map((doc) => ({
      id: doc.id,
      ...doc.data()
    }));

    const successfulReferrals = referralRecords.filter(
      (item) => item.status === "paid"
    ).length;

    const pendingReferrals = referralRecords.filter(
      (item) => item.status === "pending"
    ).length;

    return res.json({
      success: true,
      referralCode: user.referralCode || null,
      referralCount: referralRecords.length,
      successfulReferrals,
      pendingReferrals,
      totalEarned: referralRecords
        .filter((item) => item.status === "paid")
        .reduce((total, item) => total + Number(item.rewardAmount || 0), 0)
    });

  } catch (error) {
    console.error("Referral details error:", error);

    return res.status(500).json({
      success: false,
      message: "Unable to load referral details."
    });
  }
});

  
// --------------------------------------------------
// INITIALIZE PRIMARY ADMIN (OWNER)
// --------------------------------------------------

app.post(
  "/api/admin/initialize-owner",
  requireAuth,
  async (req, res) => {
    try {
      if (!requireFirebase(res)) return;

      const setupSecret = String(req.body.setupSecret || "");

      if (
        !process.env.OWNER_SETUP_SECRET ||
        !safeCompare(setupSecret, process.env.OWNER_SETUP_SECRET)
      ) {
        return res.status(403).json({
          success: false,
          message: "Owner setup authorization failed."
        });
      }

      const existingOwner = await admins()
        .where("role", "==", "owner")
        .limit(1)
        .get();

      if (!existingOwner.empty) {
        return res.status(409).json({
          success: false,
          message: "The primary admin has already been initialized."
        });
      }

      const userDoc = await users().doc(req.uid).get();

      if (!userDoc.exists) {
        return res.status(404).json({
          success: false,
          message: "User account not found."
        });
      }

      const user = userDoc.data();

      await admins().doc(req.uid).set({
        uid: req.uid,
        fullName: user.fullName || "",
        email: user.email || "",
        phoneNumber: user.phoneNumber || "",
        role: "owner",
        status: "active",
        permissions: ["*"],
        createdAt: FieldValue.serverTimestamp()
      });

      await writeAdminLog(req.uid, "owner_initialized");

      return res.json({
        success: true,
        message: "Primary admin account initialized."
      });

    } catch (error) {
      console.error("Owner initialization error:", error);

      return res.status(500).json({
        success: false,
        message: "Unable to initialize owner account."
      });
    }
  }
);


// --------------------------------------------------
// ADMIN PROFILE
// --------------------------------------------------

app.get(
  "/api/admin/profile",
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      return res.json({
        success: true,
        admin: {
          uid: req.uid,
          fullName: req.admin.fullName || "",
          email: req.admin.email || "",
          phoneNumber: req.admin.phoneNumber || "",
          role: req.admin.role,
          status: req.admin.status,
          permissions: req.admin.permissions || []
        }
      });

    } catch (error) {
      console.error("Admin profile error:", error);

      return res.status(500).json({
        success: false,
        message: "Unable to load admin profile."
      });
    }
  }
);


// --------------------------------------------------
// ADMIN OVERVIEW
// --------------------------------------------------

app.get(
  "/api/admin/overview",
  requireAuth,
  requireAdmin,
  requirePermission("dashboard.view"),
  async (req, res) => {
    try {
      const [userSnapshot, transactionSnapshot, paymentSnapshot] =
        await Promise.all([
          users().get(),
          transactions().get(),
          payments().get()
        ]);

      const customerCount = userSnapshot.size;

      const successfulTransactions = transactionSnapshot.docs
        .map((doc) => doc.data())
        .filter((item) => item.status === "success");

      const successfulPayments = paymentSnapshot.docs
        .map((doc) => doc.data())
        .filter((item) => item.status === "success");

      const walletLiability = userSnapshot.docs.reduce(
        (total, doc) =>
          total + Number(doc.data().walletBalance || 0),
        0
      );

      const totalWalletFunding = successfulPayments.reduce(
        (total, item) => total + Number(item.amount || 0),
        0
      );

      return res.json({
        success: true,
        overview: {
          customers: customerCount,
          transactions: transactionSnapshot.size,
          successfulTransactions: successfulTransactions.length,
          successfulWalletFundings: successfulPayments.length,
          totalWalletFunding,
          walletLiability
        }
      });

    } catch (error) {
      console.error("Admin overview error:", error);

      return res.status(500).json({
        success: false,
        message: "Unable to load admin overview."
      });
    }
  }
);

// --------------------------------------------------
// ADMIN CUSTOMER LIST
// --------------------------------------------------

app.get(
  "/api/admin/users",
  requireAuth,
  requireAdmin,
  requirePermission("users.view"),
  async (req, res) => {
    try {
      const snapshot = await users()
        .limit(100)
        .get();

      const customers = snapshot.docs.map((doc) => {
        const user = doc.data();

        return {
          uid: doc.id,
          fullName: user.fullName || "",
          email: user.email || "",
          phoneNumber: user.phoneNumber || "",
          status: user.status || "active",
          walletBalance: Number(user.walletBalance || 0),
          createdAt: user.createdAt || null
        };
      });

      return res.json({
        success: true,
        customers
      });

    } catch (error) {
      console.error("Admin customer list error:", error);

      return res.status(500).json({
        success: false,
        message: "Unable to load customers."
      });
    }
  }
);


// --------------------------------------------------
// ADMIN ACTIVATE OR SUSPEND CUSTOMER
// --------------------------------------------------

app.post(
  "/api/admin/users/:uid/status",
  requireAuth,
  requireAdmin,
  requirePermission("users.manage"),
  async (req, res) => {
    try {
      const uid = String(req.params.uid || "");
      const status = String(req.body.status || "");

      if (!uid || !["active", "suspended"].includes(status)) {
        return res.status(400).json({
          success: false,
          message: "Invalid customer or account status."
        });
      }

      const userRef = users().doc(uid);
      const userDoc = await userRef.get();

      if (!userDoc.exists) {
        return res.status(404).json({
          success: false,
          message: "Customer not found."
        });
      }

      await userRef.update({
        status,
        statusUpdatedAt: FieldValue.serverTimestamp(),
        statusUpdatedBy: req.uid
      });

      await writeAdminLog(req.uid, "customer_status_updated", {
        customerUid: uid,
        newStatus: status
      });

      return res.json({
        success: true,
        message: `Customer account ${status}.`
      });

    } catch (error) {
      console.error("Customer status update error:", error);

      return res.status(500).json({
        success: false,
        message: "Unable to update customer status."
      });
    }
  }
);


// --------------------------------------------------
// ADMIN TRANSACTION LIST
// --------------------------------------------------

app.get(
  "/api/admin/transactions",
  requireAuth,
  requireAdmin,
  requirePermission("transactions.view"),
  async (req, res) => {
    try {
      const snapshot = await transactions()
        .limit(100)
        .get();

      const records = snapshot.docs.map((doc) => ({
        id: doc.id,
        ...doc.data()
      }));

      records.sort((a, b) => {
        const dateA = a.createdAt?.toMillis
          ? a.createdAt.toMillis()
          : 0;
        const dateB = b.createdAt?.toMillis
          ? b.createdAt.toMillis()
          : 0;

        return dateB - dateA;
      });

      return res.json({
        success: true,
        transactions: records
      });

    } catch (error) {
      console.error("Admin transactions error:", error);

      return res.status(500).json({
        success: false,
        message: "Unable to load transactions."
      });
    }
  }
);
  
// --------------------------------------------------
// ADMIN ACTIVITY LOGS
// --------------------------------------------------

app.get(
  "/api/admin/logs",
  requireAuth,
  requireAdmin,
  requirePermission("logs.view"),
  async (req, res) => {
    try {
      const snapshot = await adminLogs()
        .limit(100)
        .get();

      const logs = snapshot.docs.map((doc) => ({
        id: doc.id,
        ...doc.data()
      }));

      logs.sort((a, b) => {
        const dateA = a.createdAt?.toMillis
          ? a.createdAt.toMillis()
          : 0;
        const dateB = b.createdAt?.toMillis
          ? b.createdAt.toMillis()
          : 0;

        return dateB - dateA;
      });

      return res.json({
        success: true,
        logs
      });

    } catch (error) {
      console.error("Admin logs error:", error);

      return res.status(500).json({
        success: false,
        message: "Unable to load admin logs."
      });
    }
  }
);


// --------------------------------------------------
// ADMIN VENDOR BALANCES
// --------------------------------------------------

app.get(
  "/api/admin/vendor-balances",
  requireAuth,
  requireAdmin,
  requirePermission("vendors.view"),
  async (req, res) => {
    try {
      // Supplier APIs have not yet been connected.
      // Never display invented or estimated balances.

      return res.status(503).json({
        success: false,
        message: "Vendor balance integration is not configured yet.",
        balances: {
          clubkonnect: null,
          vtukonnect: null
        },
        lastUpdated: null
      });

    } catch (error) {
      console.error("Vendor balance error:", error);

      return res.status(500).json({
        success: false,
        message: "Unable to retrieve vendor balances."
      });
    }
  }
);
                      
// --------------------------------------------------
// API NOT FOUND
// --------------------------------------------------

app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: "The requested API route was not found."
  });
});


// --------------------------------------------------
// GLOBAL ERROR HANDLER
// --------------------------------------------------

app.use((error, req, res, next) => {
  console.error("Server error:", error);

  if (res.headersSent) {
    return next(error);
  }

  return res.status(500).json({
    success: false,
    message: "An unexpected server error occurred."
  });
});


// --------------------------------------------------
// START SERVER
// --------------------------------------------------

const PORT = process.env.PORT || 3000;

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`My VTU server running on port ${PORT}`);
  });
}

module.exports = app;
    

 // --------------------------------------------------
// VERIFY OTP AND CREATE ACCOUNT
// --------------------------------------------------

app.post("/api/auth/register/verify", async (req, res) => {
  let createdUserUid = null;

  try {
    if (!requireFirebase(res)) return;

    const email = String(req.body.email || "")
      .trim()
      .toLowerCase();

    const otp = String(req.body.otp || "").trim();

    if (!validEmail(email) || !/^\d{6}$/.test(otp)) {
      return res.status(400).json({
        success: false,
        message: "Enter your email and the 6-digit verification code."
      });
    }

    const pendingRef = pendingRegistrations().doc(hashValue(email));
    const pendingDoc = await pendingRef.get();

    if (!pendingDoc.exists) {
      return res.status(400).json({
        success: false,
        message: "Registration not found. Please register again."
      });
    }

    const pending = pendingDoc.data();

    if (pending.expiresAt < Date.now()) {
      await pendingRef.delete();

      return res.status(400).json({
        success: false,
        message: "Verification code expired. Please register again."
      });
    }

    if (pending.attempts >= 5) {
      await pendingRef.delete();

      return res.status(429).json({
        success: false,
        message: "Too many incorrect attempts. Please register again."
      });
    }

    const submittedHash = otpHash(email, otp);

    if (!safeCompare(submittedHash, pending.otpHash)) {
      await pendingRef.update({
        attempts: FieldValue.increment(1)
      });

      return res.status(400).json({
        success: false,
        message: "Incorrect verification code."
      });
    }

    const existingEmail = await auth.getUserByEmail(email)
      .catch(() => null);

    const existingPhone = await auth.getUserByPhoneNumber(pending.phone)
      .catch(() => null);

    if (existingEmail || existingPhone) {
      await pendingRef.delete();

      return res.status(409).json({
        success: false,
        message: "An account already exists with this email or phone number."
      });
    }

    // Firebase account does not need a password here.
    // My VTU verifies passwords using the stored bcrypt hash.
    const userRecord = await auth.createUser({
      email,
      emailVerified: true,
      phoneNumber: pending.phone,
      displayName: pending.fullName,
      disabled: false
    });

    createdUserUid = userRecord.uid;

    const referralCode = makeReferralCode();
    let referredBy = null;

    if (pending.referralCode) {
      const referralSnapshot = await users()
        .where("referralCode", "==", pending.referralCode)
        .limit(1)
        .get();

      if (
        !referralSnapshot.empty &&
        referralSnapshot.docs[0].id !== userRecord.uid
      ) {
        referredBy = referralSnapshot.docs[0].id;
      }
    }

    await users().doc(userRecord.uid).set({
      fullName: pending.fullName,
      email,
      emailVerified: true,
      phoneNumber: pending.phone,
      passwordHash: pending.passwordHash,
      role: "customer",
      status: "active",
      walletBalance: 0,
      purchasePinHash: null,
      pinAttempts: 0,
      pinLockedUntil: null,
      referralCode,
      referredBy,
      createdAt: FieldValue.serverTimestamp()
    });

    if (referredBy) {
      await referrals().add({
        referrerUid: referredBy,
        referredUid: userRecord.uid,
        rewardAmount: 10,
        status: "pending",
        createdAt: FieldValue.serverTimestamp()
      });
    }

    await pendingRef.delete();

    return res.json({
      success: true,
      message: "Your account has been created. Please log in."
    });

  } catch (error) {
    console.error("OTP verification error:", error);

    // Clean up an incomplete Firebase account if creation failed.
    if (createdUserUid) {
      await auth.deleteUser(createdUserUid).catch(() => {});
    }

    return res.status(500).json({
      success: false,
      message: "Unable to verify your account. Please try again."
    });
  }
});
      

// CLUBKONNECT AIRTIME CONNECTION
const CLUBKONNECT_USER_ID = process.env.CLUBKONNECT_USER_ID;
const CLUBKONNECT_API_KEY = process.env.CLUBKONNECT_API_KEY;

async function clubKonnectAirtime({
  network,
  amount,
  phone,
  requestId
}) {
  if (!CLUBKONNECT_USER_ID || !CLUBKONNECT_API_KEY) {
    throw new Error("ClubKonnect credentials are missing");
  }

  const params = new URLSearchParams({
    UserID: CLUBKONNECT_USER_ID,
    APIKey: CLUBKONNECT_API_KEY,
    MobileNetwork: String(network),
    Amount: String(amount),
    MobileNumber: String(phone),
    RequestID: String(requestId)
  });

  const url =
    "https://www.nellobytesystems.com/APIAirtimeV1.asp?" +
    params.toString();

  const response = await axios.get(url, {
    timeout: 30000
  });

  return response.data;
}
  

app.get("/api/airtime/networks", requireAuth, async (req, res) => {
  try {
    if (!CLUBKONNECT_USER_ID || !CLUBKONNECT_API_KEY) {
      return res.status(503).json({
        success: false,
        message: "ClubKonnect credentials are missing"
      });
    }

    const response = await axios.get(
      "https://www.nellobytesystems.com/APIAirtimeNetworkV2.asp",
      {
        params: {
          UserID: CLUBKONNECT_USER_ID,
          APIKey: CLUBKONNECT_API_KEY
        },
        timeout: 20000
      }
    );

    return res.json({
      success: true,
      networks: response.data
    });
  } catch (error) {
    console.error("ClubKonnect network check failed:", error.message);

    return res.status(502).json({
      success: false,
      message: "Unable to connect to ClubKonnect"
    });
  }
});
      
