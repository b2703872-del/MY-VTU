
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
