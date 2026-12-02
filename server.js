
const express = require("express");
const cors = require("cors");
const admin = require("firebase-admin");
const fs = require("fs");
const path = require("path");
require("dotenv").config();

const app = express();

app.use(cors());
app.use(express.json());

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

// Homepage
app.get("/", (req, res) => {
  res.json({
    success: true,
    message: "My VTU Backend is running"
  });
});

// Health check
app.get("/api/health", (req, res) => {
  res.status(firebaseConnected ? 200 : 503).json({
    success: true,
    service: "My VTU API",
    status: "online",
    firebase: firebaseConnected,
    firebaseError: firebaseConnected ? null : firebaseError
  });
});

// Export app for Vercel
module.exports = app;
  
