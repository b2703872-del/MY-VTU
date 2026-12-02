const express = require("express");
const cors = require("cors");
require("dotenv").config();

const app = express();

app.use(cors());
app.use(express.json());

app.get("/", (req, res) => {
  res.json({
    success: true,
    message: "My VTU Backend is running"
  });
});

app.get("/api/health", (req, res) => {
  res.json({
    success: true,
    service: "My VTU API",
    status: "online"
  });
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log(`My VTU server running on port ${PORT}`);
});
