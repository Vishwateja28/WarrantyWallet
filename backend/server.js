const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const multer = require("multer");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const nodemailer = require("nodemailer");
const cloudinary = require("cloudinary").v2;
const { Readable } = require("stream");
require("dotenv").config();

const app = express();
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  console.warn("WARNING: JWT_SECRET is missing. Set a strong random secret in deployment environment variables.");
}

app.use(
  cors({
    origin: process.env.FRONTEND_ORIGIN
      ? process.env.FRONTEND_ORIGIN.split(",").map((s) => s.trim())
      : true,
  })
);
app.use(express.json({ limit: "1mb" }));

cloudinary.config({
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
  api_key: process.env.CLOUDINARY_API_KEY,
  api_secret: process.env.CLOUDINARY_API_SECRET,
});

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 8 * 1024 * 1024 },
});

const userSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true, maxlength: 80 },
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    passwordHash: { type: String, required: true },
    resetCodeHash: { type: String, default: "" },
    resetCodeExpiresAt: { type: Date, default: null },
  },
  { timestamps: true }
);
const User = mongoose.model("User", userSchema);

const productSchema = new mongoose.Schema(
  {
    owner: { type: mongoose.Schema.Types.ObjectId, required: true, ref: "User", index: true },
    name: { type: String, required: true, trim: true, maxlength: 100 },
    category: { type: String, default: "Other" },
    brand: { type: String, default: "" },
    serial: { type: String, default: "" },
    purchaseDate: { type: String, required: true },
    warrantyMonths: { type: Number, required: true, min: 0, max: 600 },
    price: { type: String, default: "" },
    seller: { type: String, default: "" },
    notes: { type: String, default: "" },
    invoiceName: { type: String, default: "" },
    invoiceUrl: { type: String, default: "" },
    invoicePublicId: { type: String, default: "" },
    invoiceResourceType: { type: String, default: "image" },
    createdAt: { type: Date, default: Date.now },
  },
  { timestamps: true }
);

const serviceSchema = new mongoose.Schema(
  {
    owner: { type: mongoose.Schema.Types.ObjectId, required: true, ref: "User", index: true },
    productId: { type: mongoose.Schema.Types.ObjectId, required: true, ref: "Product" },
    date: { type: String, required: true },
    type: { type: String, default: "Repair" },
    provider: { type: String, default: "" },
    cost: { type: Number, default: 0, min: 0 },
    notes: { type: String, default: "" },
  },
  { timestamps: true }
);

const Product = mongoose.model("Product", productSchema);
const Service = mongoose.model("Service", serviceSchema);

function signToken(user) {
  if (!JWT_SECRET) throw new Error("JWT_SECRET is not configured");
  return jwt.sign({ sub: String(user._id) }, JWT_SECRET, {
    expiresIn: "12h",
    issuer: "warrantywallet",
  });
}

function hashResetCode(code) {
  return crypto.createHash("sha256").update(String(code)).digest("hex");
}

function smtpReady() {
  return !!(process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS);
}

async function sendRecoveryEmail(toEmail, userName, code) {
  const transporter = nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: Number(process.env.SMTP_PORT || 587),
    secure: Number(process.env.SMTP_PORT) === 465,
    auth: {
      user: process.env.SMTP_USER,
      pass: process.env.SMTP_PASS,
    },
  });

  await transporter.sendMail({
    from: process.env.SMTP_FROM || process.env.SMTP_USER,
    to: toEmail,
    subject: "WarrantyWallet — Password Reset Code",
    text: `Hi ${userName},\n\nYour WarrantyWallet password reset code is: ${code}\n\nThis code expires in 15 minutes. If you did not request a password reset, you can safely ignore this email.`,
    html: `
      <div style="font-family:Inter,Arial,sans-serif;max-width:480px;margin:auto;padding:24px;border:1px solid #e7ecf3;border-radius:14px;">
        <h2 style="margin:0 0 12px;color:#172235;">Reset your password</h2>
        <p style="color:#536078;font-size:14px;line-height:1.6;">Hi ${userName}, use the 6-digit verification code below to reset your WarrantyWallet password:</p>
        <div style="margin:20px 0;padding:16px;background:#eef2ff;border-radius:10px;text-align:center;font-size:28px;font-weight:800;letter-spacing:6px;color:#4361ee;">
          ${code}
        </div>
        <p style="color:#738097;font-size:12px;">This code expires in 15 minutes.</p>
      </div>
    `,
  });
}

async function requireAuth(req, res, next) {
  try {
    const h = req.headers.authorization || "";
    if (!h.startsWith("Bearer ")) {
      return res.status(401).json({ message: "Please sign in to continue." });
    }
    if (!JWT_SECRET) {
      return res.status(503).json({ message: "Authentication is not configured on the server." });
    }
    const payload = jwt.verify(h.slice(7), JWT_SECRET, { issuer: "warrantywallet" });
    const user = await User.findById(payload.sub).select("_id name email");
    if (!user) {
      return res.status(401).json({ message: "Account not found. Please sign in again." });
    }
    req.user = user;
    next();
  } catch (e) {
    return res.status(401).json({ message: "Your session is invalid or expired. Please sign in again." });
  }
}

const outProduct = (p) => {
  const x = p.toObject ? p.toObject() : p;
  return {
    id: String(x._id || x.id),
    name: x.name,
    category: x.category,
    brand: x.brand,
    serial: x.serial,
    purchaseDate: x.purchaseDate,
    warrantyMonths: x.warrantyMonths,
    price: x.price,
    seller: x.seller,
    notes: x.notes,
    invoiceName: x.invoiceName,
    invoiceUrl: x.invoiceUrl,
    createdAt: x.createdAt,
  };
};

const outService = (s) => {
  const x = s.toObject ? s.toObject() : s;
  return {
    id: String(x._id || x.id),
    productId: String(x.productId),
    date: x.date,
    type: x.type,
    provider: x.provider,
    cost: x.cost,
    notes: x.notes,
  };
};

const cloudReady = () =>
  !!(
    process.env.CLOUDINARY_CLOUD_NAME &&
    process.env.CLOUDINARY_API_KEY &&
    process.env.CLOUDINARY_API_SECRET
  );

function uploadCloud(file) {
  return new Promise((resolve, reject) => {
    const stream = cloudinary.uploader.upload_stream(
      {
        resource_type: "auto",
        folder: "warrantywallet/invoices",
        use_filename: true,
        unique_filename: true,
      },
      (err, result) => (err ? reject(err) : resolve(result))
    );
    Readable.from(file.buffer).pipe(stream);
  });
}

app.get("/", (_req, res) => res.json({ name: "WarrantyWallet API", status: "ok" }));

// --- Auth Routes ---

app.post("/api/auth/register", async (req, res, next) => {
  try {
    const name = String(req.body.name || "").trim();
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");

    if (name.length < 2) {
      return res.status(400).json({ message: "Please enter your full name (at least 2 characters)." });
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ message: "Enter a valid email address." });
    }
    if (password.length < 8) {
      return res.status(400).json({ message: "Password must be at least 8 characters." });
    }
    if (await User.exists({ email })) {
      return res.status(409).json({ message: "An account with this email already exists. Please sign in." });
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const user = await User.create({ name, email, passwordHash });

    res.status(201).json({
      token: signToken(user),
      user: { id: String(user._id), name: user.name, email: user.email },
    });
  } catch (e) {
    if (e.code === 11000) {
      return res.status(409).json({ message: "An account with this email already exists." });
    }
    next(e);
  }
});

app.post("/api/auth/login", async (req, res, next) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");
    const user = await User.findOne({ email });

    if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
      return res.status(401).json({ message: "Email or password is incorrect." });
    }

    res.json({
      token: signToken(user),
      user: { id: String(user._id), name: user.name, email: user.email },
    });
  } catch (e) {
    next(e);
  }
});

app.post("/api/auth/forgot-password", async (req, res, next) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ message: "Enter a valid email address." });
    }

    const user = await User.findOne({ email });
    // Always return a generic success message if account does not exist to avoid email enumeration
    if (!user) {
      return res.json({
        message: "If an account exists for that email, a 6-digit recovery code has been generated.",
        emailSent: smtpReady(),
      });
    }

    const code = String(crypto.randomInt(100000, 1000000));
    user.resetCodeHash = hashResetCode(code);
    user.resetCodeExpiresAt = new Date(Date.now() + 15 * 60 * 1000); // 15 minutes
    await user.save();

    if (smtpReady()) {
      await sendRecoveryEmail(user.email, user.name, code);
      return res.json({
        message: "We sent a 6-digit verification code to your email address.",
        emailSent: true,
      });
    }

    // Fallback when SMTP is not configured in deployment
    return res.json({
      message: "Recovery code generated. (SMTP email not configured — use the preview code below.)",
      emailSent: false,
      demoCode: code,
    });
  } catch (e) {
    next(e);
  }
});

app.post("/api/auth/reset-password", async (req, res, next) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const code = String(req.body.code || "").trim();
    const newPassword = String(req.body.newPassword || "");

    if (!email || !code) {
      return res.status(400).json({ message: "Email and 6-digit verification code are required." });
    }
    if (newPassword.length < 8) {
      return res.status(400).json({ message: "New password must be at least 8 characters." });
    }

    const user = await User.findOne({ email });
    if (
      !user ||
      !user.resetCodeHash ||
      !user.resetCodeExpiresAt ||
      user.resetCodeExpiresAt.getTime() < Date.now() ||
      user.resetCodeHash !== hashResetCode(code)
    ) {
      return res.status(400).json({ message: "Invalid or expired recovery code. Please request a new one." });
    }

    user.passwordHash = await bcrypt.hash(newPassword, 12);
    user.resetCodeHash = "";
    user.resetCodeExpiresAt = null;
    await user.save();

    res.json({
      message: "Password updated successfully.",
      token: signToken(user),
      user: { id: String(user._id), name: user.name, email: user.email },
    });
  } catch (e) {
    next(e);
  }
});

app.get("/api/auth/me", requireAuth, (req, res) =>
  res.json({ user: { id: String(req.user._id), name: req.user.name, email: req.user.email } })
);

app.get("/api/health", (_req, res) =>
  res.json({
    status: "ok",
    database: mongoose.connection.readyState === 1 ? "connected" : "disconnected",
    fileStorage: cloudReady() ? "configured" : "not configured",
    emailRecovery: smtpReady() ? "smtp-configured" : "demo-fallback",
  })
);

// --- Product Routes ---

app.get("/api/products", requireAuth, async (req, res, next) => {
  try {
    const products = await Product.find({ owner: req.user._id }).sort({ createdAt: -1 }).lean();
    res.json(products.map(outProduct));
  } catch (e) {
    next(e);
  }
});

app.post("/api/products", requireAuth, upload.single("invoice"), async (req, res, next) => {
  try {
    const b = req.body;
    const d = {
      name: String(b.name || "").trim(),
      category: b.category || "Other",
      brand: b.brand || "",
      serial: b.serial || "",
      purchaseDate: b.purchaseDate,
      warrantyMonths: Number(b.warrantyMonths),
      price: b.price || "",
      seller: b.seller || "",
      notes: b.notes || "",
    };

    if (!d.name || !d.purchaseDate || !Number.isFinite(d.warrantyMonths) || d.warrantyMonths < 0) {
      return res.status(400).json({ message: "Product name, purchase date and warranty duration are required." });
    }

    if (req.file) {
      if (!cloudReady()) {
        return res.status(503).json({ message: "Cloudinary is not configured on the backend." });
      }
      const f = await uploadCloud(req.file);
      d.invoiceName = req.file.originalname;
      d.invoiceUrl = f.secure_url;
      d.invoicePublicId = f.public_id;
      d.invoiceResourceType = f.resource_type || "image";
    }

    d.owner = req.user._id;
    const created = await Product.create(d);
    res.status(201).json(outProduct(created));
  } catch (e) {
    next(e);
  }
});

app.put("/api/products/:id", requireAuth, upload.single("invoice"), async (req, res, next) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) {
      return res.status(400).json({ message: "Invalid product ID" });
    }
    const p = await Product.findOne({ _id: req.params.id, owner: req.user._id });
    if (!p) {
      return res.status(404).json({ message: "Product not found" });
    }

    for (const k of ["name", "category", "brand", "serial", "purchaseDate", "price", "seller", "notes"]) {
      if (req.body[k] !== undefined) p[k] = req.body[k];
    }
    if (req.body.warrantyMonths !== undefined) {
      p.warrantyMonths = Number(req.body.warrantyMonths);
    }

    if (req.file) {
      if (!cloudReady()) {
        return res.status(503).json({ message: "Cloudinary is not configured on the backend." });
      }
      const f = await uploadCloud(req.file);
      p.invoiceName = req.file.originalname;
      p.invoiceUrl = f.secure_url;
      p.invoicePublicId = f.public_id;
      p.invoiceResourceType = f.resource_type || "image";
    }

    await p.save();
    res.json(outProduct(p));
  } catch (e) {
    next(e);
  }
});

app.delete("/api/products/:id", requireAuth, async (req, res, next) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) {
      return res.status(400).json({ message: "Invalid product ID" });
    }
    const p = await Product.findOne({ _id: req.params.id, owner: req.user._id });
    if (!p) {
      return res.status(404).json({ message: "Product not found" });
    }

    if (p.invoicePublicId && cloudReady()) {
      try {
        await cloudinary.uploader.destroy(p.invoicePublicId, {
          resource_type: p.invoiceResourceType || "image",
        });
      } catch (_) {}
    }

    await Service.deleteMany({ productId: p._id, owner: req.user._id });
    await p.deleteOne();
    res.json({ message: "Product deleted" });
  } catch (e) {
    next(e);
  }
});

// --- Service Routes ---

app.get("/api/services", requireAuth, async (req, res, next) => {
  try {
    const services = await Service.find({ owner: req.user._id }).sort({ date: -1 }).lean();
    res.json(services.map(outService));
  } catch (e) {
    next(e);
  }
});

app.post("/api/services", requireAuth, async (req, res, next) => {
  try {
    const { productId, date, type, provider, cost, notes } = req.body || {};
    if (!mongoose.isValidObjectId(productId)) {
      return res.status(400).json({ message: "Select a valid product" });
    }
    if (!date) {
      return res.status(400).json({ message: "Service date is required" });
    }
    if (!(await Product.exists({ _id: productId, owner: req.user._id }))) {
      return res.status(404).json({ message: "Product not found" });
    }

    const created = await Service.create({
      owner: req.user._id,
      productId,
      date,
      type: type || "Repair",
      provider: provider || "",
      cost: Number(cost || 0),
      notes: notes || "",
    });
    res.status(201).json(outService(created));
  } catch (e) {
    next(e);
  }
});

app.delete("/api/services/:id", requireAuth, async (req, res, next) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) {
      return res.status(400).json({ message: "Invalid service ID" });
    }
    const s = await Service.findOneAndDelete({ _id: req.params.id, owner: req.user._id });
    if (!s) {
      return res.status(404).json({ message: "Service record not found" });
    }
    res.json({ message: "Service record deleted" });
  } catch (e) {
    next(e);
  }
});

app.use((err, _req, res, _next) => {
  console.error(err);
  if (err instanceof multer.MulterError) {
    return res.status(400).json({
      message: err.code === "LIMIT_FILE_SIZE" ? "Invoice file exceeds 8 MB" : err.message,
    });
  }
  if (err.name === "ValidationError") {
    return res.status(400).json({ message: err.message });
  }
  res.status(500).json({ message: "Server error. Check backend logs and environment variables." });
});

const PORT = process.env.PORT || 5000;
async function start() {
  if (!process.env.MONGODB_URI) throw new Error("Missing MONGODB_URI environment variable");
  await mongoose.connect(process.env.MONGODB_URI);
  console.log("MongoDB connected");
  app.listen(PORT, () => console.log("WarrantyWallet API listening on " + PORT));
}

start().catch((e) => {
  console.error("Startup failed:", e.message);
  process.exit(1);
});