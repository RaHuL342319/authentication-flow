import express from "express";
import bcrypt from "bcrypt";
import crypto from "crypto";
import mongoose from "mongoose";
import type { Request, Response, NextFunction } from "express";

const app = express();
app.use(express.json());

const PORT = 3000;
const MONGO_URI = "mongodb://127.0.0.1:27017/my_express_db";

const THIRTY_MINUTES = 30 * 60 * 1000;

// ---------------------------------------------------------
// MONGOOSE SCHEMAS & MODELS
// ---------------------------------------------------------
const userSchema = new mongoose.Schema({
  username: { type: String, required: true, unique: true },
  password: { type: String, required: true },
});

const sessionSchema = new mongoose.Schema({
  sessionId: { type: String, required: true, unique: true },
  userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
  // MongoDB automatically purges documents when the clock hits 'expiresAt'
  expiresAt: { type: Date, required: true, expires: 0 }
});

const Session = mongoose.model("Session", sessionSchema);
const User = mongoose.model("User", userSchema);

// ---------------------------------------------------------
// DATABASE CONNECTION & SERVER START
// ---------------------------------------------------------
mongoose
  .connect(MONGO_URI)
  .then(() => {
    console.log("Successfully connected to MongoDB.");
    app.listen(PORT, () => {
      console.log(`App is running on PORT ${PORT}`);
    });
  })
  .catch((error) => {
    console.error("Database connection failed:", error);
  });

// ---------------------------------------------------------
// SLIDING EXPIRY MIDDLEWARE
// ---------------------------------------------------------
const requireAuth = async (req: Request, res: Response, next: NextFunction) => {
  try {
    // Extract sessionId from cookie header string
    const sessionId = req.headers.cookie?.split("sessionId=")[1]?.split(";")[0];

    if (!sessionId) {
      return res.status(401).json({
        status: 401,
        error: { message: "Unauthorized. Please log in." }
      });
    }

    const session = await Session.findOne({ sessionId });

    if (!session || new Date() > session.expiresAt) {
      return res.status(401).json({
        status: 401,
        error: { message: "Session expired. Please log in again." }
      });
    }

    // EXTEND EXPIRE TIME: Bump expiration out another 30 mins
    const newExpiry = new Date(Date.now() + THIRTY_MINUTES);
    session.expiresAt = newExpiry;
    await session.save();

    // Bump browser cookie out another 30 mins
    res.cookie("sessionId", sessionId, {
      httpOnly: true,
      expires: newExpiry,
    });

    req.userId = session.userId;
    next();
  } catch (error) {
    console.error(error);
    return res.status(500).json({
      status: 500,
      error: { message: "Internal server error" }
    });
  }
};

// ---------------------------------------------------------
// ROUTES
// ---------------------------------------------------------

app.post("/signup", async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({
        status: 400,
        error: { message: "All fields required" }
      });
    }

    const isUserExists = await User.findOne({ username });
    if (isUserExists) {
      return res.status(400).json({
        status: 400,
        error: { message: "User already exists." }
      });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const newUser = new User({
      username,
      password: hashedPassword,
    });
    await newUser.save();

    return res.status(201).json({
      status: 201,
      data: { message: "User created successfully" }
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({
      status: 500,
      error: { message: "Internal server error" }
    });
  }
});

app.post("/signin", async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({
        status: 400,
        error: { message: "All fields required" }
      });
    }

    const user = await User.findOne({ username });
    if (!user) {
      return res.status(401).json({
        status: 401,
        error: { message: "Invalid credentials" }
      });
    }

    const isValidPassword = await bcrypt.compare(password, user.password);
    if (!isValidPassword) {
      return res.status(401).json({
        status: 401,
        error: { message: "Invalid credentials" }
      });
    }

    const sessionId = crypto.randomBytes(32).toString("hex");
    const sessionExpiry = new Date(Date.now() + THIRTY_MINUTES);

    const newSession = new Session({
      sessionId,
      userId: user._id,
      expiresAt: sessionExpiry,
    });
    await newSession.save();

    res.cookie("sessionId", sessionId, {
      httpOnly: true,
      expires: sessionExpiry,
    });

    return res.status(200).json({
      status: 200,
      data: { message: "Login Successful" }
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({
      status: 500,
      error: { message: "Internal server error" }
    });
  }
});

// Example Protected Route to prove sliding session updates work
app.get("/dashboard", requireAuth, async (req, res) => {
  try {
    const user = await User.findById(req.userId).select("-password");
    return res.status(200).json({
      status: 200,
      data: {
        message: "Secure data accessed successfully",
        user
      }
    });
  } catch (error) {
    return res.status(500).json({
      status: 500,
      error: { message: "Internal server error" }
    });
  }
});