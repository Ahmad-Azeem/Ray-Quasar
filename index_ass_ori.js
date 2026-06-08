require('dotenv').config();
const express = require('express');
const cors = require('cors');
const { MongoClient, ObjectId } = require('mongodb');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const app = express();
const port = 3000;

app.use(cors());
app.use(express.json());

let db;

async function connectToMongoDB() {
  console.log("Script is running...");
  const uri = "mongodb://localhost:27017";
  const client = new MongoClient(uri);
  try {
    console.log("Attempting to connect to MongoDB...");
    await client.connect();
    console.log("Connected to MongoDB!");
    db = client.db("testDB");
  } catch (err) {
    console.error("Error:", err);
  }
}

connectToMongoDB();

// ----- Middleware -----

const authenticate = (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: "Unauthorized" });

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    res.status(401).json({ error: "Invalid token" });
  }
};

const authorize = (roles) => (req, res, next) => {
  if (!roles.includes(req.user.role)) return res.status(403).json({ error: "Forbidden" });
  next();
};

// -------------------------- USER ROUTES --------------------------

app.post('/users/register', async (req, res) => {
  try {
    const { email, password, role, ...otherData } = req.body;
    if (!email || !password) return res.status(400).json({ error: "Email and password required" });

    const existingUser = await db.collection('users').findOne({ email });
    if (existingUser) return res.status(409).json({ error: "User already exists" });

    const hashedPassword = await bcrypt.hash(password, 10);
    const user = { email, password: hashedPassword, role: role || "customer", ...otherData };
    await db.collection('users').insertOne(user);
    res.status(201).json({ message: "User registered successfully" });
  } catch (err) {
    res.status(400).json({ error: "Registration failed" });
  }
});

app.post('/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ error: "Email and password required" });

    const user = await db.collection('users').findOne({ email });
    if (!user) return res.status(401).json({ error: "Invalid credentials" });

    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(401).json({ error: "Invalid credentials" });

    const token = jwt.sign(
      { userId: user._id, role: user.role },
      process.env.JWT_SECRET,
      { expiresIn: process.env.JWT_EXPIRES_IN }
    );

    res.status(200).json({ token });
  } catch (err) {
    res.status(500).json({ error: "Internal Server Error" });
  }
});

app.post('/users/book', async (req, res) => {
  try {
    const result = await db.collection('rides').insertOne(req.body);
    res.status(201).json({ id: result.insertedId });
  } catch (err) {
    res.status(400).json({ error: "Invalid Ride Data" });
  }
});

app.patch('/users/:id', async (req, res) => {
  try {
    const result = await db.collection('drivers').updateOne(
      { _id: new ObjectId(req.params.id) },
      { $set: { rating: req.body.rating } }
    );
    if (result.matchedCount === 0) return res.status(404).json({ error: "Driver Not Found" });
    res.status(200).json({ updated: result.modifiedCount });
  } catch (err) {
    res.status(500).json({ error: "Invalid Driver Id Or Data" });
  }
});

// -------------------------- USER ROUTES --------------------------

app.post('/users/register', async (req, res) => {
  try {
    const { email, password, role, ...otherData } = req.body;
    if (!email || !password) return res.status(400).json({ error: "Email and password required" });

    const existingUser = await db.collection('users').findOne({ email });
    if (existingUser) return res.status(409).json({ error: "User already exists" });

    const hashedPassword = await bcrypt.hash(password, 10);
    const user = { email, password: hashedPassword, role: role || "customer", ...otherData };
    await db.collection('users').insertOne(user);
    res.status(201).json({ message: "User registered successfully" });
  } catch (err) {
    res.status(400).json({ error: "Registration failed" });
  } 
});

// NEW: Users view driver info (only selected fields)
app.get('/users/drivers', authenticate, authorize(['customer']), async (req, res) => {
  try {
    const drivers = await db.collection('drivers').find(
      {},
      {
        projection: {
          _id: 0,
          driverName: 1,
          vehicleType: 1,
          isAvailable: 1,
          rating: 1
        }
      }
    ).toArray();

    res.status(200).json(drivers);
  } catch (err) {
    res.status(500).json({ error: "Failed to fetch driver info" });
  }
});

// -------------------------- ADMIN ROUTES --------------------------

app.get('/admin/users', authenticate, authorize(['admin','driver']), async (req, res) => {
  try {
    const users = await db.collection('users').find().toArray();
    res.status(200).json(users);
  } catch (err) {
    res.status(500).json({ error: "Failed to fetch users" });
  }
});

app.get('/admin/drivers', authenticate, authorize(['admin','driver']), async (req, res) => {
  try {
    const drivers = await db.collection('drivers').find().toArray();
    res.status(200).json(drivers);
  } catch (err) {
    res.status(500).json({ error: "Failed to fetch drivers" });
  }
});

app.delete('/admin/users/:id', authenticate, authorize(['admin','driver']), async (req, res) => {
  try {
    const result = await db.collection('users').deleteOne({ _id: new ObjectId(req.params.id) });
    if (result.deletedCount === 0) return res.status(404).json({ error: "User Not Found" });
    res.status(204).send();
  } catch (err) {
    res.status(400).json({ error: "Invalid User Id Or Data" });
  }
});

// -------------------------- DRIVERS ROUTES --------------------------

app.post('/drivers/register', async (req, res) => {
  try {
    const { email, password, ...otherData } = req.body;
    if (!email || !password) return res.status(400).json({ error: "Email and password required" });

    const existingDriver = await db.collection('drivers').findOne({ email });
    if (existingDriver) return res.status(409).json({ error: "Driver already exists" });

    const hashedPassword = await bcrypt.hash(password, 10);
    const driver = { email, password: hashedPassword, role: "driver", ...otherData };

    await db.collection('drivers').insertOne(driver);
    res.status(201).json({ message: "Driver registered successfully" });
  } catch (err) {
    res.status(400).json({ error: "Registration failed" });
  }
});

// NEW: Driver login
app.post('/drivers/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ error: "Email and password required" });

    const driver = await db.collection('drivers').findOne({ email });
    if (!driver) return res.status(401).json({ error: "Invalid credentials" });

    const match = await bcrypt.compare(password, driver.password);
    if (!match) return res.status(401).json({ error: "Invalid credentials" });

    const token = jwt.sign(
      { userId: driver._id, role: "driver" },
      process.env.JWT_SECRET,
      { expiresIn: process.env.JWT_EXPIRES_IN }
    );

    res.status(200).json({ token });
  } catch (err) {
    res.status(500).json({ error: "Internal Server Error" });
  }
});

// NEW: Driver delete own account
app.delete('/drivers/me', authenticate, authorize(['driver']), async (req, res) => {
  try {
    const result = await db.collection('drivers').deleteOne({ _id: new ObjectId(req.user.userId) });
    if (result.deletedCount === 0) return res.status(404).json({ error: "Driver account not found" });
    res.status(200).json({ message: "Driver account deleted successfully" });
  } catch (err) {
    res.status(500).json({ error: "Error deleting driver account" });
  }
});

app.patch('/drivers/:id', async (req, res) => {
  try {
    const result = await db.collection('rides').updateOne(
      { _id: new ObjectId(req.params.id) },
      { $set: { status: req.body.status } }
    );
    if (result.matchedCount === 0) return res.status(404).json({ error: "Ride Not Found" });
    res.status(200).json({ updated: result.modifiedCount });
  } catch (err) {
    res.status(500).json({ error: "Invalid Ride Id Or Data" });
  }
});

app.post('/drivers/acceptBook', async (req, res) => {
  try {
    const result = await db.collection('rides').insertOne(req.body);
    res.status(201).json({ id: result.insertedId });
  } catch (err) {
    res.status(400).json({ error: "Invalid Ride Data" });
  }
});

// -------------------------- RIDES ROUTES --------------------------

app.get('/rides', async (req, res) => {
  try {
    const rides = await db.collection('rides').find().toArray();
    res.status(200).json(rides);
  } catch (err) {
    res.status(500).json({ error: "Failed to fetch rides" });
  }
});

app.delete('/rides/:id', async (req, res) => {
  try {
    const result = await db.collection('rides').deleteOne({ _id: new ObjectId(req.params.id) });
    if (result.deletedCount === 0) return res.status(404).json({ error: "Ride Not Found" });
    res.status(200).json({ deleted: result.deletedCount });
  } catch (err) {
    res.status(400).json({ error: "Invalid Ride Id Or Data" });
  }
});

// -------------------------- ANALYTICS --------------------------

app.get('/analytics/passengers', async (req, res) => {
  try {
    const collection = db.collection('users');
    const pipeline = [
      {
        '$lookup': {
          'from': 'rides',
          'localField': 'userName',
          'foreignField': 'userName',
          'as': 'usersRides'
        }
      },
      { '$unwind': '$usersRides' },
      {
        '$group': {
          '_id': '$userName',
          'totalRides': { '$sum': 1 },
          'totalFare': { '$sum': '$usersRides.fare' },
          'avgDistance': { '$sum': '$usersRides.distance' }
        }
      },
      {
        '$project': {
          'userName': '$_id',
          'totalRides': 1,
          'totalFare': 1,
          'avgDistance': 1,
          '_id': 0
        }
      }
    ];

    const analytics = await collection.aggregate(pipeline).toArray();
    res.json(analytics);
  } catch (error) {
    console.error('Error executing aggregation pipeline:', error);
    res.status(500).send('Internal Server Error');
  }
});

app.listen(port, () => {
  console.log(`Server running on port ${port}`);
});