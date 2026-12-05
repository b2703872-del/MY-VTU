
const express = require("express");
const cors = require("cors");
const admin = require("firebase-admin");
const bcrypt = require("bcryptjs");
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

// ======================================
// FIREBASE
// ======================================

let firebaseConnected = false;

try {
  const serviceAccount = JSON.parse(
    process.env.FIREBASE_SERVICE_ACCOUNT_JSON || "null"
  );

  if (!serviceAccount) {
    throw new Error("Firebase credentials are missing");
  }

  if (!admin.apps.length) {
    admin.initializeApp({
      credential: admin.credential.cert(serviceAccount)
    });
  }

  firebaseConnected = true;
} catch (error) {
  console.error("Firebase error:", error.message);
}

const db = () => admin.firestore();
const auth = () => admin.auth();
const FV = admin.firestore.FieldValue;

const users = () => db().collection("users");
const admins = () => db().collection("admins");
const transactions = () => db().collection("transactions");
const payments = () => db().collection("paystackPayments");
const referrals = () => db().collection("referrals");
const logs = () => db().collection("adminLogs");

// ======================================
// HELPERS
// ======================================

function normalizePhone(phone) {
  if (typeof phone !== "string") return null;

  const value = phone.replace(/[\s-]/g, "");

  if (/^\+234[789][01]\d{8}$/.test(value)) return value;

  if (/^0[789][01]\d{8}$/.test(value)) {
    return "+234" + value.substring(1);
  }

  return null;
}

function referralCode() {
  return "MYVTU" + crypto.randomBytes(5).toString("hex").toUpperCase();
}

function errorResponse(res, error, message) {
  console.error(message, error.message);
  return res.status(500).json({
    success: false,
    message
  });
}

async function paystack(endpoint, method = "GET", body) {
  const secret = process.env.PAYSTACK_SECRET_KEY;

  if (!secret) throw new Error("Paystack is not configured");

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

async function logAdmin(uid, action, details = {}) {
  await logs().add({
    adminUid: uid,
    action,
    details,
    createdAt: FV.serverTimestamp()
  });
}

// ======================================
// AUTHENTICATION
// ======================================

async function requireAuth(req, res, next) {
  try {
    if (!firebaseConnected) {
      return res.status(503).json({
        success: false,
        message: "Firebase unavailable"
      });
    }

    const header = req.headers.authorization || "";

    if (!header.startsWith("Bearer ")) {
      return res.status(401).json({
        success: false,
        message: "Login required"
      });
    }

    req.user = await auth().verifyIdToken(
      header.substring(7),
      true
    );

    next();
  } catch (error) {
    return res.status(401).json({
      success: false,
      message: "Invalid or expired login"
    });
  }
}

async function requireAdmin(req, res, next) {
  try {
    const snapshot = await admins().doc(req.user.uid).get();

    if (!snapshot.exists || snapshot.data().status !== "active") {
      return res.status(403).json({
        success: false,
        message: "Admin access denied"
      });
    }

    req.admin = snapshot.data();
    next();
  } catch (error) {
    return errorResponse(res, error, "Admin verification failed");
  }
}

function permission(name) {
  return (req, res, next) => {
    if (
      req.admin.role === "owner" ||
      (req.admin.permissions || []).includes(name)
    ) {
      return next();
    }

    return res.status(403).json({
      success: false,
      message: "Permission denied"
    });
  };
}

// ======================================
// HEALTH
// ======================================

app.get("/", (req, res) => {
  res.json({
    success: true,
    service: "My VTU API",
    status: "online"
  });
});

app.get("/api/health", async (req, res) => {
  try {
    if (!firebaseConnected) throw new Error("Firebase unavailable");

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
      status: "offline",
      firebase: false
    });
  }
});

// ======================================
// CUSTOMER REGISTRATION
// ======================================

app.post("/api/auth/register", async (req, res) => {
  let uid = null;

  try {
    const { fullName, phone, password, referralCode: suppliedCode } = req.body;

    const phoneNumber = normalizePhone(phone);

    if (!phoneNumber || typeof fullName !== "string") {
      return res.status(400).json({
        success: false,
        message: "Enter your name and valid phone number"
      });
    }

    if (
      typeof password !== "string" ||
      password.length < 6 ||
      password.length > 128
    ) {
      return res.status(400).json({
        success: false,
        message: "Password must contain at least 6 characters"
      });
    }

    const name = fullName.trim();

    if (name.length < 2 || name.length > 100) {
      return res.status(400).json({
        success: false,
        message: "Enter a valid name"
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
    let cleanCode = null;

    if (suppliedCode) {
      cleanCode = String(suppliedCode).trim().toUpperCase();

      const result = await users()
        .where("referralCode", "==", cleanCode)
        .limit(1)
        .get();

      if (!result.empty) {
        referrerUid = result.docs[0].id;
      }
    }

    const firebaseUser = await auth().createUser({
      phoneNumber,
      displayName: name
    });

    uid = firebaseUser.uid;

    const passwordHash = await bcrypt.hash(password, 12);

    let code = referralCode();

    while (
      !(await users()
        .where("referralCode", "==", code)
        .limit(1)
        .get()).empty
    ) {
      code = referralCode();
    }

    await users().doc(uid).set({
      uid,
      fullName: name,
      phoneNumber,
      passwordHash,
      role: "customer",
      status: "active",
      walletBalance: 0,
      referralCode: code,
      referredBy: referrerUid,
      purchasePinHash: null,
      createdAt: FV.serverTimestamp()
    });

    if (referrerUid) {
      await referrals().doc(uid).set({
        referredUserId: uid,
        referrerUserId: referrerUid,
        referralCode: cleanCode,
        rewardAmount: 10,
        status: "pending",
        createdAt: FV.serverTimestamp()
      });
    }

    const customToken = await auth().createCustomToken(uid);

    res.status(201).json({
      success: true,
      message: "Account created successfully",
      customToken,
      referralCode: code
    });

  } catch (error) {
    if (uid) {
      try {
        await auth().deleteUser(uid);
        await users().doc(uid).delete();
      } catch (_) {}
    }

    return errorResponse(res, error, "Registration failed");
  }
});

// ======================================
// CUSTOMER LOGIN
// ======================================

app.post("/api/auth/login", async (req, res) => {
  try {
    const phoneNumber = normalizePhone(req.body.phone);
    const password = req.body.password;

    if (!phoneNumber || typeof password !== "string") {
      return res.status(400).json({
        success: false,
        message: "Enter your phone number and password"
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

    const doc = result.docs[0];
    const user = doc.data();

    if (user.status !== "active") {
      return res.status(403).json({
        success: false,
        message: "Account unavailable"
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

    const customToken = await auth().createCustomToken(doc.id);

    res.json({
      success: true,
      customToken
    });
  } catch (error) {
    return errorResponse(res, error, "Login failed");
  }
});

// ======================================
// RESET PASSWORD
// ======================================

app.post("/api/auth/reset-password", requireAuth, async (req, res) => {
  try {
    const password = req.body.newPassword;

    if (
      typeof password !== "string" ||
      password.length < 6 ||
      password.length > 128
    ) {
      return res.status(400).json({
        success: false,
        message: "Password must contain at least 6 characters"
      });
    }

    const ref = users().doc(req.user.uid);
    const snapshot = await ref.get();

    if (!snapshot.exists || snapshot.data().status !== "active") {
      return res.status(403).json({
        success: false,
        message: "Account unavailable"
      });
    }

    await ref.update({
      passwordHash: await bcrypt.hash(password, 12),
      passwordUpdatedAt: FV.serverTimestamp()
    });

    await auth().revokeRefreshTokens(req.user.uid);

    res.json({
      success: true,
      message: "Password updated. Please log in again."
    });
  } catch (error) {
    return errorResponse(res, error, "Password reset failed");
  }
});

// ======================================
// WALLET BALANCE
// ======================================

app.get("/api/wallet/balance", requireAuth, async (req, res) => {
  try {
    const snapshot = await users().doc(req.user.uid).get();

    if (!snapshot.exists) {
      return res.status(404).json({
        success: false,
        message: "Wallet not found"
      });
    }

    res.json({
      success: true,
      balance: Number(snapshot.data().walletBalance || 0)
    });
  } catch (error) {
    return errorResponse(res, error, "Could not load wallet");
  }
});

// ======================================
// PAYSTACK INITIALIZE
// ======================================

app.post(
  "/api/payments/paystack/initialize",
  requireAuth,
  async (req, res) => {
    try {
      const amount = Number(req.body.amount);

      if (
        !Number.isInteger(amount) ||
        amount < 100 ||
        amount > 500000
      ) {
        return res.status(400).json({
          success: false,
          message: "Amount must be between ₦100 and ₦500,000"
        });
      }

      const snapshot = await users().doc(req.user.uid).get();

      if (!snapshot.exists || snapshot.data().status !== "active") {
        return res.status(403).json({
          success: false,
          message: "Account unavailable"
        });
      }

      const user = snapshot.data();

      // Paystack requires a usable email address.
      // This generated address is a placeholder and must be
      // replaced with a real customer email before live funding.
      const email = user.email ||
        ("customer-" + req.user.uid + "@myvtu.invalid");

      const reference = "MYVTU_" +
        crypto.randomBytes(16).toString("hex");

      const data = await paystack(
        "/transaction/initialize",
        "POST",
        {
          email,
          amount: amount * 100,
          reference,
          currency: "NGN",
          metadata: {
            userId: req.user.uid,
            purpose: "wallet_funding"
          }
        }
      );

      await payments().doc(reference).set({
        userId: req.user.uid,
        amount,
        reference,
        status: "pending",
        createdAt: FV.serverTimestamp()
      });

      res.json({
        success: true,
        authorizationUrl: data.authorization_url,
        reference
      });
    } catch (error) {
      return errorResponse(res, error, "Could not initialize payment");
    }
  }
);

// ======================================
// VERIFY AND CREDIT PAYSTACK PAYMENT
// ======================================

async function verifyAndCredit(reference, expectedUid) {
  const paymentRef = payments().doc(reference);
  const paymentSnapshot = await paymentRef.get();

  if (!paymentSnapshot.exists) {
    throw new Error("Payment reference not found");
  }

  const payment = paymentSnapshot.data();

  if (expectedUid && payment.userId !== expectedUid) {
    throw new Error("Payment does not belong to this account");
  }

  if (payment.status === "success") {
    return { alreadyCredited: true };
  }

  const verified = await paystack(
    "/transaction/verify/" + encodeURIComponent(reference)
  );

  if (
    verified.status !== "success" ||
    verified.reference !== reference ||
    verified.currency !== "NGN" ||
    Number(verified.amount) !== payment.amount * 100 ||
    verified.metadata?.userId !== payment.userId
  ) {
    throw new Error("Payment verification failed");
  }

  const userRef = users().doc(payment.userId);
  const transactionRef = transactions().doc(reference);

  await db().runTransaction(async (tx) => {
    const freshPayment = await tx.get(paymentRef);

    if (!freshPayment.exists) throw new Error("Payment missing");

    if (freshPayment.data().status === "success") return;

    const userSnapshot = await tx.get(userRef);

    if (!userSnapshot.exists) throw new Error("Customer missing");

    const balance = Number(userSnapshot.data().walletBalance || 0);

    tx.update(userRef, {
      walletBalance: balance + payment.amount
    });

    tx.update(paymentRef, {
      status: "success",
      verifiedAt: FV.serverTimestamp()
    });

    tx.set(transactionRef, {
      userId: payment.userId,
      type: "wallet_funding",
      amount: payment.amount,
      reference,
      status: "success",
      createdAt: FV.serverTimestamp()
    });
  });

  return { alreadyCredited: false };
}

app.post(
  "/api/payments/paystack/verify",
  requireAuth,
  async (req, res) => {
    try {
      const reference = String(req.body.reference || "");

      if (!reference) {
        return res.status(400).json({
          success: false,
          message: "Payment reference required"
        });
      }

      await verifyAndCredit(reference, req.user.uid);

      res.json({
        success: true,
        message: "Payment verified"
      });
    } catch (error) {
      return errorResponse(res, error, "Payment verification failed");
    }
  }
);

// ======================================
// PAYSTACK WEBHOOK
// ======================================

app.post("/api/payments/paystack/webhook", async (req, res) => {
  try {
    const signature = req.headers["x-paystack-signature"];
    const secret = process.env.PAYSTACK_SECRET_KEY;

    if (!signature || !secret || !req.rawBody) {
      return res.sendStatus(400);
    }

    const expected = crypto
      .createHmac("sha512", secret)
      .update(req.rawBody)
      .digest("hex");

    const a = Buffer.from(signature);
    const b = Buffer.from(expected);

    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return res.sendStatus(401);
    }

    const event = req.body;

    if (
      event.event === "charge.success" &&
      event.data?.reference
    ) {
      await verifyAndCredit(event.data.reference);
    }

    res.sendStatus(200);
  } catch (error) {
    console.error("Paystack webhook error:", error.message);
    res.sendStatus(500);
  }
});

// ======================================
// TRANSACTION HISTORY
// ======================================

app.get("/api/transactions", requireAuth, async (req, res) => {
  try {
    const result = await transactions()
      .where("userId", "==", req.user.uid)
      .limit(100)
      .get();

    const items = result.docs.map(doc => ({
      id: doc.id,
      ...doc.data()
    }));

    res.json({
      success: true,
      transactions: items
    });
  } catch (error) {
    return errorResponse(res, error, "Could not load transactions");
  }
});

// ======================================
// REFERRAL INFORMATION
// ======================================

app.get("/api/referrals/me", requireAuth, async (req, res) => {
  try {
    const user = await users().doc(req.user.uid).get();

    if (!user.exists) {
      return res.status(404).json({
        success: false,
        message: "Account not found"
      });
    }

    const result = await referrals()
      .where("referrerUserId", "==", req.user.uid)
      .get();

    let earned = 0;
    let pending = 0;

    result.docs.forEach(doc => {
      const item = doc.data();

      if (item.status === "rewarded") earned += 10;
      if (item.status === "pending") pending += 10;
    });

    res.json({
      success: true,
      referralCode: user.data().referralCode,
      referralLink: "https://my-vtu-2kyj.vercel.app/register.html?ref=" +
        encodeURIComponent(user.data().referralCode),
      totalInvited: result.size,
      earned,
      pending
    });
  } catch (error) {
    return errorResponse(res, error, "Could not load referrals");
  }
});

// ======================================
// REFERRAL REWARD PROCESSOR
// ======================================

// Call this only from a future backend purchase handler
// AFTER the vendor confirms a successful data purchase.
// Never call it directly from customer-facing frontend code.

async function rewardSuccessfulDataPurchase(customerUid, purchaseId) {
  const referralRef = referrals().doc(customerUid);
  const purchaseRef = transactions().doc(purchaseId);

  await db().runTransaction(async (tx) => {
    const referralSnapshot = await tx.get(referralRef);
    const purchaseSnapshot = await tx.get(purchaseRef);

    if (!referralSnapshot.exists || !purchaseSnapshot.exists) return;

    const referral = referralSnapshot.data();
    const purchase = purchaseSnapshot.data();

    if (
      referral.status !== "pending" ||
      purchase.userId !== customerUid ||
      purchase.status !== "success" ||
      purchase.type !== "data"
    ) {
      return;
    }

    const referrerRef = users().doc(referral.referrerUserId);
    const referrerSnapshot = await tx.get(referrerRef);

    if (!referrerSnapshot.exists) return;

    const balance = Number(
      referrerSnapshot.data().walletBalance || 0
    );

    tx.update(referrerRef, {
      walletBalance: balance + 10
    });

    tx.update(referralRef, {
      status: "rewarded",
      rewardAmount: 10,
      rewardedAt: FV.serverTimestamp(),
      qualifyingPurchaseId: purchaseId
    });

    const rewardTransaction = transactions().doc(
      "REF_" + customerUid
    );

    tx.set(rewardTransaction, {
      userId: referral.referrerUserId,
      type: "referral_reward",
      amount: 10,
      status: "success",
      reference: "REF_" + customerUid,
      createdAt: FV.serverTimestamp()
    });
  });
}

// ======================================
// OWNER ADMIN INITIALIZATION
// ======================================

app.post(
  "/api/admin/initialize-owner",
  requireAuth,
  async (req, res) => {
    try {
      const secret =
      req.headers["x-admin-bootstrap-secret"] || "";

      const configuredSecret = process.env.ADMIN_BOOTSTRAP_SECRET;
      const ownerPhone = normalizePhone(
        process.env.PRIMARY_ADMIN_PHONE || ""
      );

      if (!configuredSecret || !ownerPhone) {
        return res.status(503).json({
          success: false,
          message: "Owner setup is not configured"
        });
      }

      if (
        !secret ||
        secret.length !== configuredSecret.length ||
        !crypto.timingSafeEqual(
          Buffer.from(secret),
          Buffer.from(configuredSecret)
        )
      ) {
        return res.status(403).json({
          success: false,
          message: "Invalid setup secret"
        });
      }

      const userRef = users().doc(req.user.uid);
      const userSnapshot = await userRef.get();

      if (!userSnapshot.exists) {
        return res.status(404).json({
          success: false,
          message: "User account not found"
        });
      }

      const user = userSnapshot.data();

      if (user.phoneNumber !== ownerPhone) {
        return res.status(403).json({
          success: false,
          message: "This phone number is not the configured owner"
        });
      }

      await admins().doc(req.user.uid).set({
        uid: req.user.uid,
        fullName: user.fullName,
        phoneNumber: user.phoneNumber,
        role: "owner",
        status: "active",
        permissions: ["all"],
        createdAt: FV.serverTimestamp()
      });

      await logAdmin(req.user.uid, "OWNER_INITIALIZED");

      res.json({
        success: true,
        message: "Owner admin initialized"
      });

    } catch (error) {
      return errorResponse(res, error, "Owner setup failed");
    }
  }
);

// ======================================
// ADMIN PERMISSIONS
// ======================================

const ALLOWED_PERMISSIONS = [
  "view_dashboard",
  "manage_customers",
  "manage_transactions",
  "manage_wallets",
  "manage_referrals",
  "manage_staff",
  "manage_services",
  "manage_support",
  "view_reports",
  "manage_settings",
  "view_logs",
  "manage_vendors"
];

// ======================================
// ADMIN OVERVIEW
// ======================================

app.get(
  "/api/admin/overview",
  requireAuth,
  requireAdmin,
  permission("view_dashboard"),
  async (req, res) => {
    try {
      const [customerResult, transactionResult, referralResult] =
        await Promise.all([
          users().where("role", "==", "customer").get(),
          transactions().get(),
          referrals().get()
        ]);

      let totalWalletBalance = 0;

      customerResult.docs.forEach(doc => {
        totalWalletBalance += Number(
          doc.data().walletBalance || 0
        );
      });

      res.json({
        success: true,
        customers: customerResult.size,
        transactions: transactionResult.size,
        referrals: referralResult.size,
        totalWalletBalance
      });

    } catch (error) {
      return errorResponse(res, error, "Could not load admin overview");
    }
  }
);

// ======================================
// ADMIN CUSTOMER MANAGEMENT
// ======================================

app.get(
  "/api/admin/customers",
  requireAuth,
  requireAdmin,
  permission("manage_customers"),
  async (req, res) => {
    try {
      const result = await users()
        .where("role", "==", "customer")
        .limit(100)
        .get();

      const customers = result.docs.map(doc => {
        const user = doc.data();

        return {
          uid: doc.id,
          fullName: user.fullName,
          phoneNumber: user.phoneNumber,
          status: user.status,
          walletBalance: Number(user.walletBalance || 0),
          createdAt: user.createdAt || null
        };
      });

      res.json({
        success: true,
        customers
      });

    } catch (error) {
      return errorResponse(res, error, "Could not load customers");
    }
  }
);

// ======================================
// SUSPEND CUSTOMER
// ======================================

app.post(
  "/api/admin/customers/:uid/suspend",
  requireAuth,
  requireAdmin,
  permission("manage_customers"),
  async (req, res) => {
    try {
      const uid = req.params.uid;

      if (uid === req.user.uid) {
        return res.status(400).json({
          success: false,
          message: "You cannot suspend yourself"
        });
      }

      const userRef = users().doc(uid);
      const snapshot = await userRef.get();

      if (!snapshot.exists || snapshot.data().role !== "customer") {
        return res.status(404).json({
          success: false,
          message: "Customer not found"
        });
      }

      await userRef.update({
        status: "suspended",
        suspendedAt: FV.serverTimestamp()
      });

      await auth().revokeRefreshTokens(uid);

      await logAdmin(req.user.uid, "CUSTOMER_SUSPENDED", {
        customerUid: uid
      });

      res.json({
        success: true,
        message: "Customer suspended"
      });

    } catch (error) {
      return errorResponse(res, error, "Could not suspend customer");
    }
  }
);

// ======================================
// RESTORE CUSTOMER
// ======================================

app.post(
  "/api/admin/customers/:uid/restore",
  requireAuth,
  requireAdmin,
  permission("manage_customers"),
  async (req, res) => {
    try {
      const uid = req.params.uid;
      const userRef = users().doc(uid);
      const snapshot = await userRef.get();

      if (!snapshot.exists || snapshot.data().role !== "customer") {
        return res.status(404).json({
          success: false,
          message: "Customer not found"
        });
      }

      await userRef.update({
        status: "active",
        restoredAt: FV.serverTimestamp()
      });

      await auth().revokeRefreshTokens(uid);

      await logAdmin(req.user.uid, "CUSTOMER_RESTORED", {
        customerUid: uid
      });

      res.json({
        success: true,
        message: "Customer restored"
      });

    } catch (error) {
      return errorResponse(res, error, "Could not restore customer");
    }
  }
);

// ======================================
// ADMIN TRANSACTIONS
// ======================================

app.get(
  "/api/admin/transactions",
  requireAuth,
  requireAdmin,
  permission("manage_transactions"),
  async (req, res) => {
    try {
      const result = await transactions()
        .limit(200)
        .get();

      const items = result.docs.map(doc => ({
        id: doc.id,
        ...doc.data()
      }));

      res.json({
        success: true,
        transactions: items
      });

    } catch (error) {
      return errorResponse(res, error, "Could not load transactions");
    }
  }
);

// ======================================
// ADMIN REFERRALS
// ======================================

app.get(
  "/api/admin/referrals",
  requireAuth,
  requireAdmin,
  permission("manage_referrals"),
  async (req, res) => {
    try {
      const result = await referrals()
        .limit(200)
        .get();

      res.json({
        success: true,
        referrals: result.docs.map(doc => ({
          id: doc.id,
          ...doc.data()
        }))
      });

    } catch (error) {
      return errorResponse(res, error, "Could not load referrals");
    }
  }
);

// ======================================
// CREATE STAFF ACCOUNT
// ======================================

app.post(
  "/api/admin/staff",
  requireAuth,
  requireAdmin,
  permission("manage_staff"),
  async (req, res) => {
    let uid = null;

    try {
      const { fullName, phone, password, permissions } = req.body;

      const phoneNumber = normalizePhone(phone);
      const name = typeof fullName === "string"
        ? fullName.trim()
        : "";

      if (!phoneNumber || name.length < 2 || name.length > 100) {
        return res.status(400).json({
          success: false,
          message: "Enter a valid staff name and phone number"
        });
      }

      if (
        typeof password !== "string" ||
        password.length < 8 ||
        password.length > 128
      ) {
        return res.status(400).json({
          success: false,
          message: "Staff password must be at least 8 characters"
        });
      }

      if (!Array.isArray(permissions)) {
        return res.status(400).json({
          success: false,
          message: "Select staff permissions"
        });
      }

      const cleanPermissions = [
        ...new Set(permissions)
      ];

      if (
        cleanPermissions.some(
          item => !ALLOWED_PERMISSIONS.includes(item)
        )
      ) {
        return res.status(400).json({
          success: false,
          message: "Invalid permission selected"
        });
      }

      const existing = await users()
        .where("phoneNumber", "==", phoneNumber)
        .limit(1)
        .get();

      if (!existing.empty) {
        return res.status(409).json({
          success: false,
          message: "This phone number already has an account"
        });
      }

      const staffUser = await auth().createUser({
        phoneNumber,
        displayName: name
      });

      uid = staffUser.uid;

      await users().doc(uid).set({
        uid,
        fullName: name,
        phoneNumber,
        passwordHash: await bcrypt.hash(password, 12),
        role: "staff",
        status: "active",
        walletBalance: 0,
        createdAt: FV.serverTimestamp()
      });

      await admins().doc(uid).set({
        uid,
        fullName: name,
        phoneNumber,
        role: "staff",
        status: "active",
        permissions: cleanPermissions,
        createdAt: FV.serverTimestamp()
      });

      await logAdmin(req.user.uid, "STAFF_CREATED", {
        staffUid: uid
      });

      res.status(201).json({
        success: true,
        message: "Staff account created"
      });

    } catch (error) {
      if (uid) {
        try {
          await auth().deleteUser(uid);
          await users().doc(uid).delete();
          await admins().doc(uid).delete();
        } catch (_) {}
      }

      return errorResponse(res, error, "Could not create staff account");
    }
  }
);

// ======================================
// VIEW STAFF
// ======================================

app.get(
  "/api/admin/staff",
  requireAuth,
  requireAdmin,
  permission("manage_staff"),
  async (req, res) => {
    try {
      const result = await admins()
        .where("role", "==", "staff")
        .limit(100)
        .get();

      res.json({
        success: true,
        staff: result.docs.map(doc => ({
          uid: doc.id,
          ...doc.data()
        }))
      });

    } catch (error) {
      return errorResponse(res, error, "Could not load staff");
    }
  }
);

// ======================================
// UPDATE STAFF PERMISSIONS
// ======================================

app.patch(
  "/api/admin/staff/:uid/permissions",
  requireAuth,
  requireAdmin,
  permission("manage_staff"),
  async (req, res) => {
    try {
      const uid = req.params.uid;
      const permissions = req.body.permissions;

      if (!Array.isArray(permissions)) {
        return res.status(400).json({
          success: false,
          message: "Permissions must be a list"
        });
      }

      const cleanPermissions = [...new Set(permissions)];

      if (
        cleanPermissions.some(
          item => !ALLOWED_PERMISSIONS.includes(item)
        )
      ) {
        return res.status(400).json({
          success: false,
          message: "Invalid permission selected"
        });
      }

      const staffRef = admins().doc(uid);
      const staffSnapshot = await staffRef.get();

      if (
        !staffSnapshot.exists ||
        staffSnapshot.data().role !== "staff"
      ) {
        return res.status(404).json({
          success: false,
          message: "Staff account not found"
        });
      }

      await staffRef.update({
        permissions: cleanPermissions,
        updatedAt: FV.serverTimestamp()
      });

      await logAdmin(req.user.uid, "STAFF_PERMISSIONS_UPDATED", {
        staffUid: uid,
        permissions: cleanPermissions
      });

      res.json({
        success: true,
        message: "Staff permissions updated"
      });

    } catch (error) {
      return errorResponse(res, error, "Could not update permissions");
    }
  }
);

// ======================================
// SUSPEND / RESTORE STAFF
// ======================================

app.post(
  "/api/admin/staff/:uid/status",
  requireAuth,
  requireAdmin,
  permission("manage_staff"),
  async (req, res) => {
    try {
      const uid = req.params.uid;
      const status = req.body.status;

      if (!["active", "suspended"].includes(status)) {
        return res.status(400).json({
          success: false,
          message: "Invalid staff status"
        });
      }

      const staffRef = admins().doc(uid);
      const snapshot = await staffRef.get();

      if (
        !snapshot.exists ||
        snapshot.data().role !== "staff"
      ) {
        return res.status(404).json({
          success: false,
          message: "Staff account not found"
        });
      }

      await staffRef.update({
        status,
        updatedAt: FV.serverTimestamp()
      });

      await users().doc(uid).update({ status });

      if (status === "suspended") {
        await auth().revokeRefreshTokens(uid);
        await auth().updateUser(uid, { disabled: true });
      } else {
        await auth().updateUser(uid, { disabled: false });
        await auth().revokeRefreshTokens(uid);
      }

      await logAdmin(req.user.uid, "STAFF_STATUS_UPDATED", {
        staffUid: uid,
        status
      });

      res.json({
        success: true,
        message: "Staff status updated"
      });

    } catch (error) {
      return errorResponse(res, error, "Could not update staff status");
    }
  }
);

// ======================================
// ADMIN LOGS
// ======================================

app.get(
  "/api/admin/logs",
  requireAuth,
  requireAdmin,
  permission("view_logs"),
  async (req, res) => {
    try {
      const result = await logs()
        .orderBy("createdAt", "desc")
        .limit(100)
        .get();

      res.json({
        success: true,
        logs: result.docs.map(doc => ({
          id: doc.id,
          ...doc.data()
        }))
      });

    } catch (error) {
      return errorResponse(res, error, "Could not load admin logs");
    }
  }
);

// ======================================
// VENDOR STATUS
// Real balances require provider API documentation.
// Never display invented balances.
// ======================================

app.get(
  "/api/admin/vendors/status",
  requireAuth,
  requireAdmin,
  permission("manage_vendors"),
  async (req, res) => {
    res.json({
      success: true,
      vendors: [
        {
          name: "ClubKonnect",
          configured: Boolean(process.env.CLUBKONNECT_API_KEY),
          balance: null,
          status: "awaiting_api_documentation"
        },
        {
          name: "VTUKonnect",
          configured: Boolean(process.env.VTUKONNECT_API_KEY),
          balance: null,
          status: "awaiting_api_documentation"
        }
      ],
      message: "Live balances are not available until provider API documentation is integrated."
    });
  }
);

// ======================================
// SERVER EXPORT
// ======================================

module.exports = app;
  
