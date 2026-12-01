require("dotenv").config();

const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cors = require("cors");
const db = require("./db");

const app = express();
const port = 5000;
const promiseDb = db.promise();

app.use(cors());
app.use(express.json());

const asyncRoute = (handler) => (req, res, next) =>
    Promise.resolve(handler(req, res, next)).catch(next);

const authenticate = (req, res, next) => {
    const header = req.headers.authorization;

    if (!header || !header.startsWith("Bearer ")) {
        return res.status(401).json({ message: "Authentication required" });
    }

    try {
        req.user = jwt.verify(header.split(" ")[1], process.env.JWT_SECRET);
        next();
    } catch {
        return res.status(401).json({ message: "Invalid or expired token" });
    }
};

const authorizeAdmin = (req, res, next) => {
    if (req.user.role !== "Admin") {
        return res.status(403).json({ message: "Admin access required" });
    }
    next();
};

const requireFields = (req, res, fields) => {
    const missing = fields.some(
        (field) => req.body[field] === undefined || req.body[field] === ""
    );

    if (missing) {
        res.status(400).json({ message: "Required fields are missing" });
        return false;
    }

    return true;
};

app.get("/", (req, res) => {
    res.send("FoodieHub API is running");
});

app.post("/test", (req, res) => {
    console.log(req.body);
    res.json({ message: "Data received", data: req.body });
});

// AUTH

app.post("/api/auth/register", asyncRoute(async (req, res) => {
    if (!requireFields(req, res, ["name", "email", "password"])) return;

    const { name, email, password, phone_number } = req.body;

    if (typeof password !== "string" || password.length < 8) {
        return res.status(400).json({
            message: "Password must be at least 8 characters"
        });
    }

    const [existing] = await promiseDb.query(
        "SELECT id FROM users WHERE email = ?",
        [email]
    );

    if (existing.length) {
        return res.status(409).json({ message: "Email already registered" });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const [result] = await promiseDb.query(
        "INSERT INTO users (name, phone_number, email, password, role) VALUES (?, ?, ?, ?, 'Customer')",
        [name, phone_number || null, email, hashedPassword]
    );

    res.status(201).json({
        message: "Registration successful",
        userId: result.insertId
    });
}));

app.post("/api/auth/login", asyncRoute(async (req, res) => {
    if (!requireFields(req, res, ["email", "password"])) return;

    const [users] = await promiseDb.query(
        "SELECT id, name, email, password, role FROM users WHERE email = ?",
        [req.body.email]
    );

    if (!users.length ||
        !(await bcrypt.compare(req.body.password, users[0].password))) {
        return res.status(401).json({ message: "Invalid email or password" });
    }

    if (!process.env.JWT_SECRET) {
        return res.status(500).json({ message: "JWT_SECRET is not configured" });
    }

    const user = users[0];

    const token = jwt.sign(
        { id: user.id, role: user.role },
        process.env.JWT_SECRET,
        { expiresIn: "2h" }
    );

    res.json({
        message: "Login successful",
        token,
        user: {
            id: user.id,
            name: user.name,
            email: user.email,
            role: user.role
        }
    });
}));

app.get("/api/auth/me", authenticate, asyncRoute(async (req, res) => {
    const [users] = await promiseDb.query(
        "SELECT id, name, phone_number, email, role FROM users WHERE id = ?",
        [req.user.id]
    );

    if (!users.length) {
        return res.status(404).json({ message: "User not found" });
    }

    res.json(users[0]);
}));

// CATEGORIES

app.post("/api/categories", authenticate, authorizeAdmin, asyncRoute(async (req, res) => {
    if (!requireFields(req, res, ["name"])) return;

    const [result] = await promiseDb.query(
        "INSERT INTO categories (name) VALUES (?)",
        [req.body.name]
    );

    res.status(201).json({
        message: "Category added",
        id: result.insertId
    });
}));

app.get("/api/categories", asyncRoute(async (req, res) => {
    const [rows] = await promiseDb.query(
        "SELECT * FROM categories ORDER BY id"
    );

    res.json(rows);
}));

app.get("/api/categories/:id", asyncRoute(async (req, res) => {
    const [rows] = await promiseDb.query(
        "SELECT * FROM categories WHERE id = ?",
        [req.params.id]
    );

    if (!rows.length) {
        return res.status(404).json({ message: "Category not found" });
    }

    res.json(rows[0]);
}));

app.put("/api/categories/:id", authenticate, authorizeAdmin, asyncRoute(async (req, res) => {
    if (!requireFields(req, res, ["name"])) return;

    const [result] = await promiseDb.query(
        "UPDATE categories SET name = ? WHERE id = ?",
        [req.body.name, req.params.id]
    );

    if (!result.affectedRows) {
        return res.status(404).json({ message: "Category not found" });
    }

    res.json({ message: "Category updated" });
}));

app.delete("/api/categories/:id", authenticate, authorizeAdmin, asyncRoute(async (req, res) => {
    try {
        const [result] = await promiseDb.query(
            "DELETE FROM categories WHERE id = ?",
            [req.params.id]
        );

        if (!result.affectedRows) {
            return res.status(404).json({ message: "Category not found" });
        }

        res.json({ message: "Category deleted" });
    } catch (err) {
        if (err.code === "ER_ROW_IS_REFERENCED_2") {
            return res.status(409).json({
                message: "Cannot delete a category that still has food items"
            });
        }
        throw err;
    }
}));

// FOOD ITEMS

app.post("/api/foods", authenticate, authorizeAdmin, asyncRoute(async (req, res) => {
    if (!requireFields(req, res, ["category_id", "name", "price"])) return;

    const { category_id, name, description, price, image } = req.body;

    if (!Number.isFinite(Number(price)) || Number(price) < 0) {
        return res.status(400).json({ message: "Invalid price" });
    }

    const [result] = await promiseDb.query(
        "INSERT INTO food_items (category_id, name, description, price, image) VALUES (?, ?, ?, ?, ?)",
        [category_id, name, description || null, price, image || null]
    );

    res.status(201).json({
        message: "Food item added",
        id: result.insertId
    });
}));

app.get("/api/foods", asyncRoute(async (req, res) => {
    let sql = `SELECT f.*, c.name AS category_name
               FROM food_items f
               JOIN categories c ON f.category_id = c.id
               WHERE 1 = 1`;
    const values = [];

    if (req.query.search) {
        sql += " AND f.name LIKE ?";
        values.push(`%${req.query.search}%`);
    }

    if (req.query.category_id) {
        sql += " AND f.category_id = ?";
        values.push(req.query.category_id);
    }

    if (req.query.min_price !== undefined) {
        sql += " AND f.price >= ?";
        values.push(req.query.min_price);
    }

    if (req.query.max_price !== undefined) {
        sql += " AND f.price <= ?";
        values.push(req.query.max_price);
    }

    sql += " ORDER BY f.id";

    const [rows] = await promiseDb.query(sql, values);
    res.json(rows);
}));

app.get("/api/foods/:id", asyncRoute(async (req, res) => {
    const [rows] = await promiseDb.query(
        `SELECT f.*, c.name AS category_name
         FROM food_items f
         JOIN categories c ON f.category_id = c.id
         WHERE f.id = ?`,
        [req.params.id]
    );

    if (!rows.length) {
        return res.status(404).json({ message: "Food item not found" });
    }

    res.json(rows[0]);
}));

app.put("/api/foods/:id", authenticate, authorizeAdmin, asyncRoute(async (req, res) => {
    if (!requireFields(req, res, ["category_id", "name", "price"])) return;

    const { category_id, name, description, price, image } = req.body;

    if (!Number.isFinite(Number(price)) || Number(price) < 0) {
        return res.status(400).json({ message: "Invalid price" });
    }

    const [result] = await promiseDb.query(
        `UPDATE food_items
         SET category_id = ?, name = ?, description = ?, price = ?, image = ?
         WHERE id = ?`,
        [category_id, name, description || null, price, image || null, req.params.id]
    );

    if (!result.affectedRows) {
        return res.status(404).json({ message: "Food item not found" });
    }

    res.json({ message: "Food item updated" });
}));

app.delete("/api/foods/:id", authenticate, authorizeAdmin, asyncRoute(async (req, res) => {
    try {
        const [result] = await promiseDb.query(
            "DELETE FROM food_items WHERE id = ?",
            [req.params.id]
        );

        if (!result.affectedRows) {
            return res.status(404).json({ message: "Food item not found" });
        }

        res.json({ message: "Food item deleted" });
    } catch (err) {
        if (err.code === "ER_ROW_IS_REFERENCED_2") {
            return res.status(409).json({
                message: "This food item is referenced by a cart or order"
            });
        }
        throw err;
    }
}));

app.patch("/api/foods/:id/availability", authenticate, authorizeAdmin, asyncRoute(async (req, res) => {
    if (typeof req.body.availability !== "boolean") {
        return res.status(400).json({
            message: "availability must be true or false"
        });
    }

    const [result] = await promiseDb.query(
        "UPDATE food_items SET availability = ? WHERE id = ?",
        [req.body.availability, req.params.id]
    );

    if (!result.affectedRows) {
        return res.status(404).json({ message: "Food item not found" });
    }

    res.json({ message: "Availability updated" });
}));

// ADDRESSES

app.post("/api/addresses", authenticate, asyncRoute(async (req, res) => {
    if (!requireFields(req, res, ["address_line", "city", "state", "pincode"])) return;

    const { address_line, city, state, pincode } = req.body;

    const [result] = await promiseDb.query(
        `INSERT INTO addresses (user_id, address_line, city, state, pincode)
         VALUES (?, ?, ?, ?, ?)`,
        [req.user.id, address_line, city, state, pincode]
    );

    res.status(201).json({
        message: "Address added",
        id: result.insertId
    });
}));

app.get("/api/addresses", authenticate, asyncRoute(async (req, res) => {
    const [rows] = await promiseDb.query(
        "SELECT * FROM addresses WHERE user_id = ? ORDER BY id DESC",
        [req.user.id]
    );

    res.json(rows);
}));

app.put("/api/addresses/:id", authenticate, asyncRoute(async (req, res) => {
    if (!requireFields(req, res, ["address_line", "city", "state", "pincode"])) return;

    const { address_line, city, state, pincode } = req.body;

    const [result] = await promiseDb.query(
        `UPDATE addresses
         SET address_line = ?, city = ?, state = ?, pincode = ?
         WHERE id = ? AND user_id = ?`,
        [address_line, city, state, pincode, req.params.id, req.user.id]
    );

    if (!result.affectedRows) {
        return res.status(404).json({ message: "Address not found" });
    }

    res.json({ message: "Address updated" });
}));

app.delete("/api/addresses/:id", authenticate, asyncRoute(async (req, res) => {
    const [result] = await promiseDb.query(
        "DELETE FROM addresses WHERE id = ? AND user_id = ?",
        [req.params.id, req.user.id]
    );

    if (!result.affectedRows) {
        return res.status(404).json({ message: "Address not found" });
    }

    res.json({ message: "Address deleted" });
}));

// CART

app.get("/api/cart", authenticate, asyncRoute(async (req, res) => {
    const [rows] = await promiseDb.query(
        `SELECT c.id, c.food_id, c.quantity, f.name, f.price, f.image,
                f.availability, (c.quantity * f.price) AS subtotal
         FROM cart c
         JOIN food_items f ON c.food_id = f.id
         WHERE c.user_id = ?
         ORDER BY c.id`,
        [req.user.id]
    );

    res.json(rows);
}));

app.post("/api/cart", authenticate, asyncRoute(async (req, res) => {
    if (!requireFields(req, res, ["food_id", "quantity"])) return;

    const quantity = Number(req.body.quantity);

    if (!Number.isInteger(quantity) || quantity < 1) {
        return res.status(400).json({ message: "Quantity must be a positive integer" });
    }

    const [foods] = await promiseDb.query(
        "SELECT id, availability FROM food_items WHERE id = ?",
        [req.body.food_id]
    );

    if (!foods.length) {
        return res.status(404).json({ message: "Food item not found" });
    }

    if (!foods[0].availability) {
        return res.status(400).json({ message: "Food item is unavailable" });
    }

    const [existing] = await promiseDb.query(
        "SELECT id, quantity FROM cart WHERE user_id = ? AND food_id = ? LIMIT 1",
        [req.user.id, req.body.food_id]
    );

    if (existing.length) {
        await promiseDb.query(
            "UPDATE cart SET quantity = ? WHERE id = ? AND user_id = ?",
            [existing[0].quantity + quantity, existing[0].id, req.user.id]
        );
    } else {
        await promiseDb.query(
            "INSERT INTO cart (user_id, food_id, quantity) VALUES (?, ?, ?)",
            [req.user.id, req.body.food_id, quantity]
        );
    }

    res.status(201).json({ message: "Cart updated" });
}));

app.put("/api/cart/:id", authenticate, asyncRoute(async (req, res) => {
    const quantity = Number(req.body.quantity);

    if (!Number.isInteger(quantity) || quantity < 1) {
        return res.status(400).json({ message: "Quantity must be a positive integer" });
    }

    const [result] = await promiseDb.query(
        "UPDATE cart SET quantity = ? WHERE id = ? AND user_id = ?",
        [quantity, req.params.id, req.user.id]
    );

    if (!result.affectedRows) {
        return res.status(404).json({ message: "Cart item not found" });
    }

    res.json({ message: "Cart quantity updated" });
}));

app.delete("/api/cart/:id", authenticate, asyncRoute(async (req, res) => {
    const [result] = await promiseDb.query(
        "DELETE FROM cart WHERE id = ? AND user_id = ?",
        [req.params.id, req.user.id]
    );

    if (!result.affectedRows) {
        return res.status(404).json({ message: "Cart item not found" });
    }

    res.json({ message: "Cart item removed" });
}));

// ORDERS
//api


app.post("/api/orders", authenticate, asyncRoute(async (req, res) => {
    if (!requireFields(req, res, ["address_id"])) return;

    const [addresses] = await promiseDb.query(
        "SELECT id FROM addresses WHERE id = ? AND user_id = ?",
        [req.body.address_id, req.user.id]
    );

    if (!addresses.length) {
        return res.status(400).json({ message: "Invalid delivery address" });
    }

    const [items] = await promiseDb.query(
        `SELECT c.food_id, c.quantity, f.price, f.availability
         FROM cart c
         JOIN food_items f ON f.id = c.food_id
         WHERE c.user_id = ?`,
        [req.user.id]
    );

    if (!items.length) {
        return res.status(400).json({ message: "Your cart is empty" });
    }

    if (items.some((item) => !item.availability)) {
        return res.status(400).json({
            message: "Your cart contains unavailable food items"
        });
    }

    await promiseDb.beginTransaction();

    try {
        const [order] = await promiseDb.query(
            "INSERT INTO orders (user_id, address_id, order_status) VALUES (?, ?, 'Placed')",
            [req.user.id, req.body.address_id]
        );

        for (const item of items) {
            await promiseDb.query(
                "INSERT INTO order_items (order_id, food_id, quantity) VALUES (?, ?, ?)",
                [order.insertId, item.food_id, item.quantity]
            );
        }

        await promiseDb.query("DELETE FROM cart WHERE user_id = ?", [req.user.id]);
        await promiseDb.commit();

        res.status(201).json({
            message: "Order placed",
            orderId: order.insertId,
            order_status: "Placed"
        });
    } catch (err) {
        await promiseDb.rollback();
        throw err;
    }
}));

app.get("/api/orders", authenticate, asyncRoute(async (req, res) => {
    const sql = req.user.role === "Admin"
        ? `SELECT o.*, u.name AS customer_name
           FROM orders o JOIN users u ON u.id = o.user_id
           ORDER BY o.id DESC`
        : "SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC";

    const [rows] = await promiseDb.query(
        sql,
        req.user.role === "Admin" ? [] : [req.user.id]
    );

    res.json(rows);
}));

app.get("/api/orders/:id", authenticate, asyncRoute(async (req, res) => {
    const [orders] = await promiseDb.query(
        `SELECT o.*, a.address_line, a.city, a.state, a.pincode
         FROM orders o
         JOIN addresses a ON a.id = o.address_id
         WHERE o.id = ?`,
        [req.params.id]
    );

    if (!orders.length ||
        (req.user.role !== "Admin" && orders[0].user_id !== req.user.id)) {
        return res.status(404).json({ message: "Order not found" });
    }

    const [items] = await promiseDb.query(
        `SELECT oi.food_id, oi.quantity, f.name, f.price,
                (oi.quantity * f.price) AS subtotal
         FROM order_items oi
         JOIN food_items f ON f.id = oi.food_id
         WHERE oi.order_id = ?`,
        [req.params.id]
    );

    res.json({ ...orders[0], items });
}));

app.patch("/api/orders/:id/cancel", authenticate, asyncRoute(async (req, res) => {
    const [result] = await promiseDb.query(
        `UPDATE orders SET order_status = 'Cancelled'
         WHERE id = ? AND user_id = ? AND order_status = 'Placed'`,
        [req.params.id, req.user.id]
    );

    if (!result.affectedRows) {
        return res.status(400).json({
            message: "Order not found or can no longer be cancelled"
        });
    }

    res.json({ message: "Order cancelled" });
}));

app.patch("/api/orders/:id/status", authenticate, authorizeAdmin, asyncRoute(async (req, res) => {
    const allowedStatuses = [
        "Placed",
        "Preparing",
        "Out for Delivery",
        "Delivered",
        "Cancelled"
    ];

    if (!allowedStatuses.includes(req.body.order_status)) {
        return res.status(400).json({ message: "Invalid order status" });
    }

    const [result] = await promiseDb.query(
        "UPDATE orders SET order_status = ? WHERE id = ?",
        [req.body.order_status, req.params.id]
    );

    if (!result.affectedRows) {
        return res.status(404).json({ message: "Order not found" });
    }

    res.json({ message: "Order status updated" });
}));

// ADMIN / USERS

app.get("/api/users", authenticate, authorizeAdmin, asyncRoute(async (req, res) => {
    const [rows] = await promiseDb.query(
        "SELECT id, name, phone_number, email, role, status FROM users ORDER BY id"
    );

    res.json(rows);
}));

app.get("/api/users/:id", authenticate, authorizeAdmin, asyncRoute(async (req, res) => {
    const [rows] = await promiseDb.query(
        "SELECT id, name, phone_number, email, role, status FROM users WHERE id = ?",
        [req.params.id]
    );

    if (!rows.length) {
        return res.status(404).json({ message: "User not found" });
    }

    res.json(rows[0]);
}));

app.patch("/api/users/:id/status", authenticate, authorizeAdmin, asyncRoute(async (req, res) => {
    if (!["Active", "Disabled"].includes(req.body.status)) {
        return res.status(400).json({
            message: "Status must be Active or Disabled"
        });
    }

    const [result] = await promiseDb.query(
        "UPDATE users SET status = ? WHERE id = ?",
        [req.body.status, req.params.id]
    );

    if (!result.affectedRows) {
        return res.status(404).json({ message: "User not found" });
    }

    res.json({ message: "User status updated" });
}));

app.use((err, req, res, next) => {
    console.error(err);

    if (err.code === "ER_NO_REFERENCED_ROW_2") {
        return res.status(400).json({
            message: "A referenced category, food item, or address does not exist"
        });
    }

    res.status(500).json({ message: "Internal server error" });
});

app.listen(port, () => {
    console.log(`Server running on port ${port}`);
});
