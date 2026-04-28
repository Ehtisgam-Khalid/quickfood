import express from "express";
import { createServer as createViteServer } from "vite";
import path from "path";
import { fileURLToPath } from "url";
import fs from "fs/promises";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";
import { nanoid } from "nanoid";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const DB_PATH = path.join(__dirname, "db.json");
const JWT_SECRET = process.env.JWT_SECRET || "default_secret_quickbite";

async function getDb() {
  const data = await fs.readFile(DB_PATH, "utf-8");
  return JSON.parse(data);
}

async function saveDb(db: any) {
  await fs.writeFile(DB_PATH, JSON.stringify(db, null, 2));
}

async function startServer() {
  const app = express();
  const PORT = 3000;

  app.use(express.json());

  // --- Auth Routes ---
  app.post("/api/auth/register", async (req, res) => {
    try {
      const { name, email, password, phone } = req.body;
      
      const db = await getDb();
      if (db.users.find((u: any) => u.email === email)) {
        return res.status(400).json({ message: "User already exists" });
      }

      const hashedPassword = await bcrypt.hash(password, 10);
      const user = {
        uid: nanoid(),
        name,
        email,
        phone,
        password: hashedPassword,
        role: "user",
        verified: true,
        createdAt: new Date().toISOString()
      };

      db.users.push(user);
      await saveDb(db);

      const { password: _, ...userWithoutPassword } = user;
      const token = jwt.sign({ uid: user.uid, role: user.role }, JWT_SECRET);
      
      res.status(201).json({ user: userWithoutPassword, token });
    } catch (err) {
      res.status(500).json({ message: "Server error" });
    }
  });

  app.post("/api/auth/login", async (req, res) => {
    try {
      const { email, password } = req.body;
      const db = await getDb();
      
      const user = db.users.find((u: any) => u.email === email);
      if (!user || !(await bcrypt.compare(password, user.password))) {
        return res.status(401).json({ message: "Invalid credentials" });
      }

      const { password: _, ...userWithoutPassword } = user;
      const token = jwt.sign({ uid: user.uid, role: user.role }, JWT_SECRET);
      
      res.json({ user: userWithoutPassword, token });
    } catch (err) {
      res.status(500).json({ message: "Server error" });
    }
  });

  app.get("/api/auth/me", async (req, res) => {
    try {
      const token = req.headers.authorization?.split(" ")[1];
      if (!token) return res.status(401).json({ message: "Unauthorized" });

      const decoded: any = jwt.verify(token, JWT_SECRET);
      const db = await getDb();
      const user = db.users.find((u: any) => u.uid === decoded.uid);
      
      if (!user) return res.status(401).json({ message: "User not found" });

      const { password: _, ...userWithoutPassword } = user;
      res.json(userWithoutPassword);
    } catch (err) {
      res.status(401).json({ message: "Invalid token" });
    }
  });

  // --- Product Routes ---
  app.get("/api/products", async (req, res) => {
    const db = await getDb();
    res.json(db.products);
  });

  app.get("/api/categories", async (req, res) => {
    const db = await getDb();
    res.json(db.categories);
  });

  // --- Order Routes ---
  app.post("/api/orders", async (req, res) => {
    try {
      const token = req.headers.authorization?.split(" ")[1];
      if (!token) return res.status(401).json({ message: "Unauthorized" });
      const decoded: any = jwt.verify(token, JWT_SECRET);

      const db = await getDb();
      const order = {
        id: nanoid(),
        userId: decoded.uid,
        ...req.body,
        status: "pending",
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString()
      };

      db.orders.push(order);
      await saveDb(db);
      res.status(201).json(order);
    } catch (err) {
      res.status(500).json({ message: "Failed to place order" });
    }
  });

  app.get("/api/orders", async (req, res) => {
    try {
      const token = req.headers.authorization?.split(" ")[1];
      if (!token) return res.status(401).json({ message: "Unauthorized" });
      const decoded: any = jwt.verify(token, JWT_SECRET);

      const db = await getDb();
      const user = db.users.find((u: any) => u.uid === decoded.uid);
      
      if (user?.role === 'admin') {
        res.json(db.orders);
      } else {
        res.json(db.orders.filter((o: any) => o.userId === decoded.uid));
      }
    } catch (err) {
      res.status(500).json({ message: "Failed to fetch orders" });
    }
  });

  app.get("/api/orders/:id", async (req, res) => {
    try {
      const db = await getDb();
      const order = db.orders.find((o: any) => o.id === req.params.id);
      if (!order) return res.status(404).json({ message: "Order not found" });
      res.json(order);
    } catch (err) {
      res.status(500).json({ message: "Error fetching order" });
    }
  });

  app.patch("/api/orders/:id/status", async (req, res) => {
    try {
      const token = req.headers.authorization?.split(" ")[1];
      if (!token) return res.status(401).json({ message: "Unauthorized" });
      const decoded: any = jwt.verify(token, JWT_SECRET);

      const db = await getDb();
      const user = db.users.find((u: any) => u.uid === decoded.uid);
      if (user?.role !== 'admin') {
        return res.status(403).json({ message: "Admin access required" });
      }

      const index = db.orders.findIndex((o: any) => o.id === req.params.id);
      if (index === -1) return res.status(404).json({ message: "Order not found" });

      db.orders[index].status = req.body.status;
      db.orders[index].updatedAt = new Date().toISOString();
      await saveDb(db);
      res.json(db.orders[index]);
    } catch (err) {
      res.status(500).json({ message: "Update failed" });
    }
  });

  // Vite middleware for development
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error("Failed to start server:", err);
});
