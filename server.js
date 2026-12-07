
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
